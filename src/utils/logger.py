"""
Centralized logging module - Module ghi nhật ký tập trung
"""

import logging
from datetime import datetime
from pathlib import Path
from typing import Optional


# Vietnamese log level names / Tên mức độ log tiếng Việt
LOG_LEVELS_VN = {
    'DEBUG': 'GỠ LỖI',
    'INFO': 'THÔNG TIN',
    'WARNING': 'CẢNH BÁO',
    'ERROR': 'LỖI',
    'CRITICAL': 'NGHIÊM TRỌNG'
}


class VietnameseFormatter(logging.Formatter):
    """Custom formatter with Vietnamese level names / Formatter tùy chỉnh với tên mức độ tiếng Việt"""
    
    def format(self, record):
        # Replace level name with Vietnamese
        original_levelname = record.levelname
        record.levelname_vn = LOG_LEVELS_VN.get(original_levelname, original_levelname)
        return super().format(record)


def get_logger(name: str, log_file: Optional[str] = None) -> logging.Logger:
    """Get configured logger instance / Lấy instance logger đã cấu hình"""
    logger = logging.getLogger(name)
    
    if not logger.handlers:
        logger.setLevel(logging.DEBUG)
        
        # Console handler
        console = logging.StreamHandler()
        console.setLevel(logging.INFO)
        console.setFormatter(VietnameseFormatter(
            '[%(levelname_vn)s] %(name)s: %(message)s'
        ))
        logger.addHandler(console)
        
        # File handler (optional)
        if log_file:
            Path("logs").mkdir(exist_ok=True)
            file_handler = logging.FileHandler(
                f"logs/{log_file}_{datetime.now():%Y%m%d}.log",
                encoding='utf-8'
            )
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(VietnameseFormatter(
                '%(asctime)s [%(levelname_vn)s] %(name)s: %(message)s'
            ))
            logger.addHandler(file_handler)
    
    return logger
