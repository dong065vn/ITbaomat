"""
Quarantine Manager - Manages quarantined files
"""

import os
import json
import shutil
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
from ..utils.logger import get_logger


class QuarantineManager:
    """Manages file quarantine operations"""
    
    QUARANTINE_DIR = "quarantine"
    LOG_FILE = "quarantine_log.json"
    
    def __init__(self, quarantine_path: str = None):
        self.logger = get_logger("quarantine")
        self.quarantine_path = Path(quarantine_path or self.QUARANTINE_DIR)
        self._setup()
    
    def _setup(self):
        """Setup quarantine directory"""
        self.quarantine_path.mkdir(exist_ok=True)
        
        log_file = self.quarantine_path / self.LOG_FILE
        if not log_file.exists():
            self._save_log({"quarantined_files": [], "created": datetime.now().isoformat()})
    
    def _load_log(self) -> Dict:
        """Load quarantine log"""
        log_file = self.quarantine_path / self.LOG_FILE
        try:
            with open(log_file, 'r') as f:
                return json.load(f)
        except Exception:
            return {"quarantined_files": []}
    
    def _save_log(self, log_data: Dict):
        """Save quarantine log"""
        log_file = self.quarantine_path / self.LOG_FILE
        log_data["last_updated"] = datetime.now().isoformat()
        with open(log_file, 'w') as f:
            json.dump(log_data, f, indent=2)
    
    def quarantine(self, file_path: str, threat_info: Dict = None) -> Dict:
        """
        Quarantine a file
        
        Args:
            file_path: Path to file to quarantine
            threat_info: Information about the threat
            
        Returns:
            Result dict with success status
        """
        result = {
            "success": False,
            "original_path": file_path,
            "quarantine_path": None,
            "timestamp": datetime.now().isoformat(),
            "threat_info": threat_info
        }
        
        try:
            source = Path(file_path)
            if not source.exists():
                result["error"] = "File not found"
                return result
            
            # Generate safe filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_name = f"{timestamp}_{source.name}.quarantine"
            dest = self.quarantine_path / safe_name
            
            # Move file
            shutil.move(str(source), str(dest))
            
            # Remove execute permission
            try:
                os.chmod(str(dest), 0o000)
            except Exception:
                pass
            
            result["success"] = True
            result["quarantine_path"] = str(dest)
            
            # Update log
            log_data = self._load_log()
            log_data["quarantined_files"].append(result)
            self._save_log(log_data)
            
            self.logger.info(f"Đã cách ly: {file_path} -> {dest}")
            
        except PermissionError:
            result["error"] = "Quyền bị từ chối - chạy với quyền Administrator"
            self.logger.error(f"Quyền bị từ chối khi cách ly {file_path}")
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"Lỗi cách ly {file_path}: {e}")
        
        return result
    
    def restore(self, quarantine_name: str, restore_path: str = None) -> Dict:
        """
        Restore file from quarantine
        
        Args:
            quarantine_name: Name of quarantined file
            restore_path: Path to restore to (default: original path)
            
        Returns:
            Result dict with success status
        """
        result = {"success": False}
        
        quarantine_file = self.quarantine_path / quarantine_name
        if not quarantine_file.exists():
            result["error"] = "Quarantine file not found"
            return result
        
        # Find original path from log
        if not restore_path:
            log_data = self._load_log()
            for entry in log_data.get("quarantined_files", []):
                if quarantine_name in entry.get("quarantine_path", ""):
                    restore_path = entry.get("original_path")
                    break
        
        if not restore_path:
            result["error"] = "Cannot determine restore path"
            return result
        
        try:
            # Restore permissions
            os.chmod(str(quarantine_file), 0o644)
            
            # Move back
            shutil.move(str(quarantine_file), restore_path)
            
            result["success"] = True
            result["restored_path"] = restore_path
            
            self.logger.info(f"Đã khôi phục: {quarantine_name} -> {restore_path}")
            
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"Lỗi khôi phục {quarantine_name}: {e}")
        
        return result
    
    def delete(self, quarantine_name: str) -> Dict:
        """Permanently delete quarantined file"""
        result = {"success": False, "file": quarantine_name}
        
        quarantine_file = self.quarantine_path / quarantine_name
        if not quarantine_file.exists():
            result["error"] = "File not found"
            return result
        
        try:
            os.chmod(str(quarantine_file), 0o644)
            os.remove(str(quarantine_file))
            result["success"] = True
            self.logger.info(f"Đã xóa: {quarantine_name}")
        except Exception as e:
            result["error"] = str(e)
        
        return result
    
    def list_files(self) -> List[Dict]:
        """List all quarantined files"""
        log_data = self._load_log()
        files = []
        
        for entry in log_data.get("quarantined_files", []):
            q_path = Path(entry.get("quarantine_path", ""))
            entry["exists"] = q_path.exists()
            if q_path.exists():
                entry["size"] = q_path.stat().st_size
            files.append(entry)
        
        return files
    
    def get_stats(self) -> Dict:
        """Get quarantine statistics"""
        files = self.list_files()
        return {
            "total_files": len(files),
            "existing_files": sum(1 for f in files if f.get("exists")),
            "total_size": sum(f.get("size", 0) for f in files if f.get("exists"))
        }
