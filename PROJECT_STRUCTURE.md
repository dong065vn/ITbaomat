# Sysinternals Security Scanner v3.0

## Project Structure

## 🎯 Architecture Overview

```
project-root/
│
├── run.py                    # Quick launcher
│
├── src/                      # Main source code
│   ├── __init__.py
│   │
│   ├── app/                  # Application entry
│   │   ├── __init__.py
│   │   └── main.py
│   │
│   ├── analyzers/            # Security analyzers (Business Logic)
│   │   ├── __init__.py
│   │   ├── base.py           # BaseAnalyzer class (Template Pattern)
│   │   ├── network.py        # Network connections, DNS, firewall
│   │   ├── process.py        # Process analysis, CPU, handles
│   │   ├── registry.py       # Registry persistence, IFEO, services
│   │   ├── disk.py           # Disk, ADS, ransomware detection
│   │   └── virus.py          # Virus scanner with quarantine
│   │
│   ├── core/                 # Core services
│   │   ├── __init__.py
│   │   ├── scanner.py        # ScannerOrchestrator - coordinates all
│   │   ├── threat_engine.py  # Threat analysis and recommendations
│   │   └── quarantine.py     # Quarantine file management
│   │
│   ├── data/                 # Data and configurations
│   │   ├── __init__.py
│   │   └── threat_db.py      # Threat definitions and remediation
│   │
│   ├── reports/              # Report generators
│   │   ├── __init__.py
│   │   ├── html_report.py    # HTML report with styling
│   │   └── text_report.py    # Plain text report
│   │
│   ├── ui/                   # User Interface (Tkinter)
│   │   ├── __init__.py
│   │   ├── main_window.py    # Main application window
│   │   ├── styles.py         # Colors, fonts, dimensions
│   │   └── components/       # UI components
│   │       ├── __init__.py
│   │       ├── header.py     # App header
│   │       ├── sidebar.py    # Left panel controls
│   │       ├── status_bar.py # Bottom status bar
│   │       └── tabs/         # Notebook tabs
│   │           ├── base_tab.py
│   │           ├── log_tab.py
│   │           ├── summary_tab.py
│   │           ├── network_tab.py
│   │           ├── process_tab.py
│   │           ├── registry_tab.py
│   │           ├── disk_tab.py
│   │           ├── threat_tab.py
│   │           ├── virus_tab.py
│   │           └── quarantine_tab.py
│   │
│   └── utils/                # Utilities
│       ├── __init__.py
│       ├── logger.py         # Centralized logging
│       ├── admin.py          # Admin rights check
│       └── sysinternals.py   # Sysinternals tools wrapper
│
├── config/
│   └── sysinternals.json     # Tool configurations
│
├── SysinternalsSuite/        # Sysinternals tools (external)
├── reports/                  # Generated reports
├── quarantine/               # Quarantined files
└── logs/                     # Application logs
```

## 🚀 How to Run

```bash
# Option 1: Quick launcher
python run.py

# Option 2: Module execution
python -m src.app.main
```

## 📦 Key Improvements (v3.0)

### 1. Modular Architecture
- **Separation of Concerns**: UI, Business Logic, Data separated
- **BaseAnalyzer Pattern**: All analyzers inherit from base class
- **Reusable Components**: UI components are independent

### 2. Code Quality
- **No more 1200+ line files**: Main window is now ~250 lines
- **DRY Principle**: Common patterns extracted to base classes
- **Type Hints**: Better IDE support and documentation

### 3. Maintainability
- **Easy to extend**: Add new analyzer by extending BaseAnalyzer
- **Easy to test**: Each module can be tested independently
- **Clear dependencies**: Import structure is explicit

### 4. Features
- **Same functionality** as v2.1
- **Better error handling**
- **Centralized logging**
- **Cleaner reports**

## 🔧 Adding New Analyzer

```python
# src/analyzers/new_analyzer.py
from .base import BaseAnalyzer

class NewAnalyzer(BaseAnalyzer):
    ANALYZER_NAME = "new"
    ANALYZER_DESCRIPTION = "New security analyzer"
    
    def full_scan(self, **kwargs):
        # Implementation
        pass
    
    def quick_scan(self, **kwargs):
        # Implementation
        pass
```

## 📊 Module Responsibilities

| Module | Responsibility |
|--------|---------------|
| `analyzers/` | Security scanning logic |
| `core/` | Orchestration and threat analysis |
| `ui/` | User interface only |
| `data/` | Static data and configurations |
| `reports/` | Report generation |
| `utils/` | Shared utilities |

## 🔄 Migration from v2.1

The old files (`main_gui_v2.py`, `*_analyzer.py`) are still present for reference.
The new structure in `src/` is the recommended way forward.

To fully migrate:
1. Test new version: `python run.py`
2. Verify all features work
3. Remove old files when confident
