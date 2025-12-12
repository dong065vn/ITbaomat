"""
Giao diện GUI v2.1 - Tích hợp đầy đủ 5 modules chuyên sâu
Network, Process, Registry, Disk Analysis + Virus Scanner
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import webbrowser
import os
from pathlib import Path
from datetime import datetime

# Import all modules
from security_scanner import SecurityScanner
from threat_analyzer import ThreatAnalyzer
from report_generator import ReportGenerator
from network_analyzer import NetworkAnalyzer
from process_analyzer import ProcessAnalyzer
from registry_analyzer import RegistryAnalyzer
from disk_analyzer import DiskAnalyzer
from virus_scanner import VirusScanner
from advanced_threat_database import ADVANCED_THREATS


class SecurityScannerGUI_V2:
    def __init__(self, root):
        """Khởi tạo GUI v2.1"""
        self.root = root
        self.root.title("🛡️ Sysinternals Security Scanner v2.1 - Advanced + Virus Scanner")
        self.root.geometry("1200x800")
        self.root.minsize(1000, 700)

        # Initialize all analyzers
        self.scanner = SecurityScanner()
        self.threat_analyzer = ThreatAnalyzer()
        self.reporter = ReportGenerator()
        self.network_analyzer = NetworkAnalyzer()
        self.process_analyzer = ProcessAnalyzer()
        self.registry_analyzer = RegistryAnalyzer()
        self.disk_analyzer = DiskAnalyzer()
        self.virus_scanner = VirusScanner()

        # Variables
        self.scan_running = False
        self.scan_results = {}
        self.analysis_results = None
        self.virus_scan_results = None

        # Setup UI
        self.setup_ui()

        # Check admin
        if not self.scanner.is_admin:
            messagebox.showwarning(
                "Cảnh báo - Không có quyền Admin",
                "⚠️ BẠN KHÔNG CÓ QUYỀN ADMINISTRATOR!\n\n"
                "Nhiều tính năng sẽ không hoạt động đầy đủ:\n"
                "• Network analysis (limited)\n"
                "• Process memory dump\n"
                "• Registry deep scan\n"
                "• Service analysis\n\n"
                "KHUYẾN NGHỊ: Chạy lại với quyền Administrator!"
            )

    def setup_ui(self):
        """Thiết lập giao diện"""
        style = ttk.Style()
        style.theme_use('clam')

        # Header
        header = tk.Frame(self.root, bg='#667eea', height=80)
        header.pack(fill='x')
        header.pack_propagate(False)

        title = tk.Label(
            header,
            text="🛡️ SYSINTERNALS SECURITY SCANNER v2.0",
            font=('Arial', 20, 'bold'),
            bg='#667eea',
            fg='white'
        )
        title.pack(pady=10)

        subtitle = tk.Label(
            header,
            text="Advanced Threat Detection • Network • Process • Registry • Disk • Ransomware",
            font=('Arial', 9),
            bg='#667eea',
            fg='white'
        )
        subtitle.pack()

        # Main container
        main = ttk.PanedWindow(self.root, orient='horizontal')
        main.pack(fill='both', expand=True, padx=5, pady=5)

        # Left panel - Controls
        left = ttk.Frame(main, width=280)
        main.add(left, weight=0)

        # Scan mode selection
        mode_frame = ttk.LabelFrame(left, text="⚡ Chế Độ Quét", padding="10")
        mode_frame.pack(fill='x', pady=(0, 10))

        self.scan_mode = tk.StringVar(value="quick")

        modes = [
            ("⚡ Quick Scan (2-5 phút)", "quick"),
            ("🔍 Full Scan (10-30 phút)", "full"),
            ("🔬 Deep Scan (30-60 phút)", "deep"),
            ("⚙️ Custom Scan", "custom")
        ]

        for text, value in modes:
            ttk.Radiobutton(
                mode_frame,
                text=text,
                value=value,
                variable=self.scan_mode,
                command=self.on_mode_change
            ).pack(anchor='w', pady=2)

        # Module selection (for custom scan)
        self.modules_frame = ttk.LabelFrame(left, text="📦 Modules", padding="5")
        self.modules_frame.pack(fill='x', pady=(0, 10))
        self.modules_frame.pack_forget()

        self.modules = {
            "basic": tk.BooleanVar(value=True),
            "network": tk.BooleanVar(value=True),
            "process": tk.BooleanVar(value=True),
            "registry": tk.BooleanVar(value=True),
            "disk": tk.BooleanVar(value=True)
        }

        module_names = {
            "basic": "🔧 Basic (Autoruns, Sigcheck)",
            "network": "🌐 Network Analysis",
            "process": "⚙️ Process Analysis",
            "registry": "📝 Registry Analysis",
            "disk": "💾 Disk Analysis"
        }

        for key, var in self.modules.items():
            ttk.Checkbutton(
                self.modules_frame,
                text=module_names[key],
                variable=var
            ).pack(anchor='w', pady=2)

        # Target path
        path_frame = ttk.LabelFrame(left, text="📂 Đường Dẫn", padding="10")
        path_frame.pack(fill='x', pady=(0, 10))

        self.target_path = tk.StringVar()
        ttk.Entry(path_frame, textvariable=self.target_path).pack(fill='x', pady=(0, 5))
        ttk.Button(path_frame, text="Chọn...", command=self.browse_path).pack(fill='x')
        tk.Label(path_frame, text="(Để trống = quét hệ thống)", font=('Arial', 8), fg='gray').pack()

        # Action buttons
        btn_frame = ttk.LabelFrame(left, text="🎮 Điều Khiển", padding="10")
        btn_frame.pack(fill='x', pady=(0, 10))

        self.scan_btn = ttk.Button(
            btn_frame,
            text="🔍 BẮT ĐẦU QUÉT",
            command=self.start_scan
        )
        self.scan_btn.pack(fill='x', pady=2)

        self.stop_btn = ttk.Button(
            btn_frame,
            text="⏹️ Dừng",
            command=self.stop_scan,
            state='disabled'
        )
        self.stop_btn.pack(fill='x', pady=2)

        ttk.Separator(btn_frame).pack(fill='x', pady=10)

        self.html_btn = ttk.Button(
            btn_frame,
            text="📄 Báo Cáo HTML",
            command=self.gen_html,
            state='disabled'
        )
        self.html_btn.pack(fill='x', pady=2)

        self.txt_btn = ttk.Button(
            btn_frame,
            text="📝 Báo Cáo Text",
            command=self.gen_text,
            state='disabled'
        )
        self.txt_btn.pack(fill='x', pady=2)

        # Status
        status_frame = ttk.LabelFrame(left, text="ℹ️ Trạng Thái", padding="10")
        status_frame.pack(fill='both', expand=True, pady=(0, 10))

        admin = "✅ Admin" if self.scanner.is_admin else "⚠️ No Admin"
        ttk.Label(status_frame, text=admin).pack(anchor='w')
        ttk.Label(status_frame, text="✅ Sysinternals Ready").pack(anchor='w')
        ttk.Label(status_frame, text="✅ v2.0 Advanced").pack(anchor='w')

        # Version info
        version_label = tk.Label(
            status_frame,
            text="\n🆕 NEW v2.0:\n• Network Analyzer\n• Process Forensics\n• Registry Deep Scan\n• Ransomware Detection\n• 15+ New Threats",
            font=('Arial', 8),
            fg='#667eea',
            justify='left'
        )
        version_label.pack(anchor='w', pady=(10, 0))

        # Right panel - Notebook
        right = ttk.Frame(main)
        main.add(right, weight=1)

        self.notebook = ttk.Notebook(right)
        self.notebook.pack(fill='both', expand=True)

        # Create tabs
        self.create_tabs()

        # Progress bar
        self.progress = ttk.Progressbar(self.root, mode='indeterminate')
        self.progress.pack(side='bottom', fill='x')

        # Status bar
        self.status_bar = ttk.Label(self.root, text="Sẵn sàng - v2.0 Advanced", relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side='bottom', fill='x')

    def create_tabs(self):
        """Tạo các tabs"""
        # Tab 1: Log
        log_frame = ttk.Frame(self.notebook)
        self.notebook.add(log_frame, text="📋 Log Quét")
        self.log_text = scrolledtext.ScrolledText(
            log_frame,
            wrap=tk.WORD,
            font=('Consolas', 9),
            bg='#1e1e1e',
            fg='#d4d4d4'
        )
        self.log_text.pack(fill='both', expand=True)

        # Tab 2: Summary
        summary_frame = ttk.Frame(self.notebook)
        self.notebook.add(summary_frame, text="📊 Tổng Quan")
        self.summary_text = scrolledtext.ScrolledText(summary_frame, wrap=tk.WORD, font=('Arial', 10))
        self.summary_text.pack(fill='both', expand=True)

        # Tab 3: Network
        net_frame = ttk.Frame(self.notebook)
        self.notebook.add(net_frame, text="🌐 Network")
        self.network_text = scrolledtext.ScrolledText(net_frame, wrap=tk.WORD, font=('Consolas', 9))
        self.network_text.pack(fill='both', expand=True)

        # Tab 4: Process
        proc_frame = ttk.Frame(self.notebook)
        self.notebook.add(proc_frame, text="⚙️ Process")
        self.process_text = scrolledtext.ScrolledText(proc_frame, wrap=tk.WORD, font=('Consolas', 9))
        self.process_text.pack(fill='both', expand=True)

        # Tab 5: Registry
        reg_frame = ttk.Frame(self.notebook)
        self.notebook.add(reg_frame, text="📝 Registry")
        self.registry_text = scrolledtext.ScrolledText(reg_frame, wrap=tk.WORD, font=('Consolas', 9))
        self.registry_text.pack(fill='both', expand=True)

        # Tab 6: Disk
        disk_frame = ttk.Frame(self.notebook)
        self.notebook.add(disk_frame, text="💾 Disk")
        self.disk_text = scrolledtext.ScrolledText(disk_frame, wrap=tk.WORD, font=('Consolas', 9))
        self.disk_text.pack(fill='both', expand=True)

        # Tab 7: Threats
        threat_frame = ttk.Frame(self.notebook)
        self.notebook.add(threat_frame, text="⚠️ Mối Đe Dọa")
        self.threat_text = scrolledtext.ScrolledText(threat_frame, wrap=tk.WORD, font=('Arial', 10))
        self.threat_text.pack(fill='both', expand=True)

        # Tab 8: Remediation
        remedy_frame = ttk.Frame(self.notebook)
        self.notebook.add(remedy_frame, text="🔧 Xử Lý")
        self.remedy_text = scrolledtext.ScrolledText(remedy_frame, wrap=tk.WORD, font=('Arial', 10))
        self.remedy_text.pack(fill='both', expand=True)

        # Tab 9: Virus Scanner
        virus_frame = ttk.Frame(self.notebook)
        self.notebook.add(virus_frame, text="🦠 Virus Scanner")
        self.create_virus_tab(virus_frame)

        # Tab 10: Quarantine
        quarantine_frame = ttk.Frame(self.notebook)
        self.notebook.add(quarantine_frame, text="🔒 Cách Ly")
        self.create_quarantine_tab(quarantine_frame)

    def create_virus_tab(self, parent):
        """Tạo tab Virus Scanner"""
        # Top controls
        control_frame = ttk.Frame(parent)
        control_frame.pack(fill='x', padx=5, pady=5)

        ttk.Label(control_frame, text="🦠 VIRUS SCANNER - Quét và Cách Ly Virus", 
                  font=('Arial', 12, 'bold')).pack(side='left')

        # Scan buttons
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill='x', padx=5, pady=5)

        self.virus_quick_btn = ttk.Button(btn_frame, text="⚡ Quét Nhanh", 
                                          command=self.virus_quick_scan)
        self.virus_quick_btn.pack(side='left', padx=2)

        self.virus_full_btn = ttk.Button(btn_frame, text="🔍 Quét Toàn Diện", 
                                         command=self.virus_full_scan)
        self.virus_full_btn.pack(side='left', padx=2)

        self.virus_custom_btn = ttk.Button(btn_frame, text="📁 Quét Thư Mục", 
                                           command=self.virus_custom_scan)
        self.virus_custom_btn.pack(side='left', padx=2)

        ttk.Separator(btn_frame, orient='vertical').pack(side='left', fill='y', padx=10)

        self.virus_quarantine_btn = ttk.Button(btn_frame, text="🔒 Cách Ly Tất Cả", 
                                               command=self.quarantine_all_threats,
                                               state='disabled')
        self.virus_quarantine_btn.pack(side='left', padx=2)

        # Results area
        self.virus_text = scrolledtext.ScrolledText(parent, wrap=tk.WORD, font=('Consolas', 9))
        self.virus_text.pack(fill='both', expand=True, padx=5, pady=5)

    def create_quarantine_tab(self, parent):
        """Tạo tab Quarantine"""
        # Top controls
        control_frame = ttk.Frame(parent)
        control_frame.pack(fill='x', padx=5, pady=5)

        ttk.Label(control_frame, text="🔒 QUARANTINE - Quản Lý File Cách Ly", 
                  font=('Arial', 12, 'bold')).pack(side='left')

        # Buttons
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(fill='x', padx=5, pady=5)

        ttk.Button(btn_frame, text="🔄 Làm Mới", 
                   command=self.refresh_quarantine).pack(side='left', padx=2)
        ttk.Button(btn_frame, text="♻️ Khôi Phục", 
                   command=self.restore_selected).pack(side='left', padx=2)
        ttk.Button(btn_frame, text="🗑️ Xóa Vĩnh Viễn", 
                   command=self.delete_selected).pack(side='left', padx=2)

        # Quarantine list
        list_frame = ttk.Frame(parent)
        list_frame.pack(fill='both', expand=True, padx=5, pady=5)

        columns = ('file', 'original_path', 'date', 'threat')
        self.quarantine_tree = ttk.Treeview(list_frame, columns=columns, show='headings')
        self.quarantine_tree.heading('file', text='File')
        self.quarantine_tree.heading('original_path', text='Đường Dẫn Gốc')
        self.quarantine_tree.heading('date', text='Ngày Cách Ly')
        self.quarantine_tree.heading('threat', text='Mối Đe Dọa')

        self.quarantine_tree.column('file', width=200)
        self.quarantine_tree.column('original_path', width=300)
        self.quarantine_tree.column('date', width=150)
        self.quarantine_tree.column('threat', width=200)

        scrollbar = ttk.Scrollbar(list_frame, orient='vertical', command=self.quarantine_tree.yview)
        self.quarantine_tree.configure(yscrollcommand=scrollbar.set)

        self.quarantine_tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')

    def on_mode_change(self):
        """Xử lý khi đổi scan mode"""
        if self.scan_mode.get() == "custom":
            self.modules_frame.pack(fill='x', pady=(0, 10))
        else:
            self.modules_frame.pack_forget()

    def browse_path(self):
        """Chọn đường dẫn"""
        path = filedialog.askdirectory(title="Chọn thư mục cần quét")
        if path:
            self.target_path.set(path)

    def log(self, msg):
        """Ghi log"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{timestamp}] {msg}\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()

    def update_status(self, msg):
        """Cập nhật status bar"""
        self.status_bar.config(text=msg)
        self.root.update_idletasks()

    def start_scan(self):
        """Bắt đầu quét"""
        if self.scan_running:
            messagebox.showwarning("Cảnh báo", "Quét đang chạy!")
            return

        # Clear previous results
        for widget in [self.log_text, self.summary_text, self.network_text,
                       self.process_text, self.registry_text, self.disk_text,
                       self.threat_text, self.remedy_text]:
            widget.delete(1.0, tk.END)

        # Update UI
        self.scan_running = True
        self.scan_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.html_btn.config(state='disabled')
        self.txt_btn.config(state='disabled')
        self.progress.start()

        # Run in thread
        scan_thread = threading.Thread(target=self.run_scan)
        scan_thread.daemon = True
        scan_thread.start()

    def run_scan(self):
        """Chạy quét (trong thread)"""
        try:
            self.log("="*60)
            self.log("🛡️ SYSINTERNALS SECURITY SCANNER v2.0")
            self.log("="*60)

            mode = self.scan_mode.get()
            target = self.target_path.get() or None

            self.scan_results = {}

            # Determine which modules to run
            if mode == "quick":
                self.log("Mode: ⚡ QUICK SCAN")
                modules = ["basic", "network"]
            elif mode == "full":
                self.log("Mode: 🔍 FULL SCAN")
                modules = ["basic", "network", "process", "registry"]
            elif mode == "deep":
                self.log("Mode: 🔬 DEEP SCAN - FORENSIC LEVEL")
                modules = ["basic", "network", "process", "registry", "disk"]
            else:  # custom
                self.log("Mode: ⚙️ CUSTOM SCAN")
                modules = [k for k, v in self.modules.items() if v.get()]

            total_modules = len(modules)
            current = 0

            # Basic scan
            if "basic" in modules:
                current += 1
                self.log(f"\n[{current}/{total_modules}] 🔧 BASIC SCAN...")
                self.update_status(f"Basic scan ({current}/{total_modules})...")
                self.scan_results["basic"] = self.scanner.quick_scan()

            # Network scan
            if "network" in modules:
                current += 1
                self.log(f"\n[{current}/{total_modules}] 🌐 NETWORK ANALYSIS...")
                self.update_status(f"Network analysis ({current}/{total_modules})...")
                self.scan_results["network"] = self.network_analyzer.full_network_scan()

            # Process scan
            if "process" in modules:
                current += 1
                self.log(f"\n[{current}/{total_modules}] ⚙️ PROCESS ANALYSIS...")
                self.update_status(f"Process analysis ({current}/{total_modules})...")
                self.scan_results["process"] = self.process_analyzer.full_process_scan()

            # Registry scan
            if "registry" in modules:
                current += 1
                self.log(f"\n[{current}/{total_modules}] 📝 REGISTRY ANALYSIS...")
                self.update_status(f"Registry analysis ({current}/{total_modules})...")
                self.scan_results["registry"] = self.registry_analyzer.full_registry_scan()

            # Disk scan
            if "disk" in modules:
                current += 1
                self.log(f"\n[{current}/{total_modules}] 💾 DISK ANALYSIS...")
                self.update_status(f"Disk analysis ({current}/{total_modules})...")
                paths = [target] if target else None
                self.scan_results["disk"] = self.disk_analyzer.full_disk_scan(paths)

            # Analyze results
            self.log("\n" + "="*60)
            self.log("🔍 ANALYZING RESULTS...")
            self.log("="*60)
            self.update_status("Analyzing threats...")

            self.analysis_results = self.analyze_all_results()

            # Display results
            self.display_all_results()

            self.log("\n" + "="*60)
            self.log("✅ SCAN COMPLETED!")
            self.log("="*60)
            self.update_status("Scan completed!")

            # Show summary dialog
            self.show_completion_dialog()

        except Exception as e:
            self.log(f"\n❌ ERROR: {str(e)}")
            messagebox.showerror("Lỗi", f"Đã xảy ra lỗi:\n{str(e)}")

        finally:
            self.scan_running = False
            self.scan_btn.config(state='normal')
            self.stop_btn.config(state='disabled')
            self.html_btn.config(state='normal')
            self.txt_btn.config(state='normal')
            self.progress.stop()

    def analyze_all_results(self):
        """Phân tích tất cả kết quả"""
        analysis = {
            "timestamp": datetime.now().isoformat(),
            "overall_risk": "low",
            "threat_count": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "threats": [],
            "critical_findings": []
        }

        # Analyze each module
        for module_name, results in self.scan_results.items():
            if module_name == "basic":
                # Use existing threat analyzer
                basic_analysis = self.threat_analyzer.analyze_findings(results)
                analysis["threats"].extend(basic_analysis.get("threats", []))
                for severity in ["critical", "high", "medium", "low"]:
                    analysis["threat_count"][severity] += basic_analysis.get("threat_count", {}).get(severity, 0)

            elif module_name == "network":
                self.analyze_network_results(results, analysis)

            elif module_name == "process":
                self.analyze_process_results(results, analysis)

            elif module_name == "registry":
                self.analyze_registry_results(results, analysis)

            elif module_name == "disk":
                self.analyze_disk_results(results, analysis)

        # Determine overall risk
        if analysis["threat_count"]["critical"] > 0:
            analysis["overall_risk"] = "critical"
        elif analysis["threat_count"]["high"] > 5:
            analysis["overall_risk"] = "high"
        elif analysis["threat_count"]["high"] > 0:
            analysis["overall_risk"] = "medium"

        return analysis

    def analyze_network_results(self, results, analysis):
        """Phân tích kết quả network"""
        scans = results.get("scans", {})

        # Suspicious connections
        susp_conn = scans.get("tcpview", {}).get("suspicious_connections", [])
        if susp_conn:
            for conn in susp_conn:
                analysis["threats"].append({
                    "type": "c2_connection",
                    "severity": "critical",
                    "title": f"Suspicious connection: {conn.get('foreign_address')}",
                    "details": conn,
                    "threat_info": ADVANCED_THREATS.get("c2_connection", {})
                })
                analysis["threat_count"]["critical"] += 1

        # Suspicious ports
        susp_ports = scans.get("tcpview", {}).get("suspicious_ports", [])
        if susp_ports:
            for port in susp_ports:
                analysis["threats"].append({
                    "type": "backdoor_listening",
                    "severity": "critical",
                    "title": f"Suspicious port {port.get('port')}: {port.get('description')}",
                    "details": port,
                    "threat_info": ADVANCED_THREATS.get("backdoor_listening", {})
                })
                analysis["threat_count"]["critical"] += 1

        # DNS suspicious domains
        susp_dns = scans.get("dns_cache", {}).get("suspicious_domains", [])
        if susp_dns:
            for domain in susp_dns:
                analysis["threats"].append({
                    "type": "dns_tunneling",
                    "severity": "high",
                    "title": f"Suspicious domain: {domain.get('domain')}",
                    "details": domain,
                    "threat_info": ADVANCED_THREATS.get("dns_tunneling", {})
                })
                analysis["threat_count"]["high"] += 1

    def analyze_process_results(self, results, analysis):
        """Phân tích kết quả process"""
        scans = results.get("scans", {})

        # Suspicious processes
        susp_proc = scans.get("pslist", {}).get("suspicious_processes", [])
        for proc in susp_proc:
            analysis["threats"].append({
                "type": "process_injection",
                "severity": "critical",
                "title": f"Suspicious process: {proc.get('name')}",
                "details": proc,
                "threat_info": ADVANCED_THREATS.get("process_injection", {})
            })
            analysis["threat_count"]["critical"] += 1

        # High CPU (cryptominer)
        high_cpu = scans.get("cpu_usage", {}).get("suspicious_high_cpu", [])
        for proc in high_cpu:
            analysis["threats"].append({
                "type": "cryptominer",
                "severity": "high",
                "title": f"Possible cryptominer: {proc.get('name')} ({proc.get('cpu_percent')}%)",
                "details": proc,
                "threat_info": ADVANCED_THREATS.get("cryptominer", {})
            })
            analysis["threat_count"]["high"] += 1

    def analyze_registry_results(self, results, analysis):
        """Phân tích kết quả registry"""
        scans = results.get("scans", {})

        # Persistence
        susp_pers = scans.get("persistence", {}).get("suspicious_entries", [])
        for entry in susp_pers:
            analysis["threats"].append({
                "type": "registry_persistence",
                "severity": "high",
                "title": f"Registry persistence: {entry.get('key')}",
                "details": entry,
                "threat_info": ADVANCED_THREATS.get("registry_persistence", {})
            })
            analysis["threat_count"]["high"] += 1

        # IFEO
        ifeo = scans.get("ifeo", {}).get("suspicious_entries", [])
        for entry in ifeo:
            analysis["threats"].append({
                "type": "ifeo_hijack",
                "severity": "critical",
                "title": f"IFEO hijack: {entry.get('target')}",
                "details": entry,
                "threat_info": ADVANCED_THREATS.get("ifeo_hijack", {})
            })
            analysis["threat_count"]["critical"] += 1

    def analyze_disk_results(self, results, analysis):
        """Phân tích kết quả disk"""
        scans = results.get("scans", {})

        # RANSOMWARE!
        ransomware = scans.get("ransomware", {})
        if ransomware.get("risk_level") == "CRITICAL":
            analysis["threats"].append({
                "type": "ransomware_detected",
                "severity": "critical",
                "title": "🚨 RANSOMWARE DETECTED! 🚨",
                "details": ransomware,
                "threat_info": ADVANCED_THREATS.get("ransomware_detected", {})
            })
            analysis["threat_count"]["critical"] += len(ransomware.get("ransomware_indicators", []))
            analysis["critical_findings"].append("RANSOMWARE INFECTION")

        # Mass modification
        if scans.get("recent_files", {}).get("mass_modification"):
            analysis["threats"].append({
                "type": "mass_file_modification",
                "severity": "critical",
                "title": "Mass file modification detected",
                "details": scans.get("recent_files"),
                "threat_info": ADVANCED_THREATS.get("mass_file_modification", {})
            })
            analysis["threat_count"]["critical"] += 1

        # Suspicious ADS
        susp_ads = scans.get("streams", {}).get("suspicious_streams", [])
        for ads in susp_ads:
            analysis["threats"].append({
                "type": "ads_malware",
                "severity": "high",
                "title": f"Suspicious ADS: {ads.get('file')}",
                "details": ads,
                "threat_info": ADVANCED_THREATS.get("ads_malware", {})
            })
            analysis["threat_count"]["high"] += 1

    def display_all_results(self):
        """Hiển thị tất cả kết quả"""
        # Summary tab
        self.display_summary()

        # Network tab
        if "network" in self.scan_results:
            self.display_network_results()

        # Process tab
        if "process" in self.scan_results:
            self.display_process_results()

        # Registry tab
        if "registry" in self.scan_results:
            self.display_registry_results()

        # Disk tab
        if "disk" in self.scan_results:
            self.display_disk_results()

        # Threats tab
        self.display_threats()

        # Remediation tab
        self.display_remediation()

    def display_summary(self):
        """Hiển thị tổng quan"""
        txt = self.summary_text
        txt.insert(tk.END, "="*60 + "\n")
        txt.insert(tk.END, "📊 TỔNG QUAN KẾT QUẢ QUÉT\n")
        txt.insert(tk.END, "="*60 + "\n\n")

        risk = self.analysis_results.get("overall_risk", "unknown").upper()
        risk_colors = {
            "CRITICAL": "🔴",
            "HIGH": "🟠",
            "MEDIUM": "🟡",
            "LOW": "🟢"
        }

        txt.insert(tk.END, f"Mức độ rủi ro: {risk_colors.get(risk, '⚪')} {risk}\n\n")

        threat_count = self.analysis_results.get("threat_count", {})
        txt.insert(tk.END, "THỐNG KÊ MỐI ĐE DỌA:\n")
        txt.insert(tk.END, f"  🔴 Critical: {threat_count.get('critical', 0)}\n")
        txt.insert(tk.END, f"  🟠 High:     {threat_count.get('high', 0)}\n")
        txt.insert(tk.END, f"  🟡 Medium:   {threat_count.get('medium', 0)}\n")
        txt.insert(tk.END, f"  🔵 Low:      {threat_count.get('low', 0)}\n\n")

        # Modules run
        txt.insert(tk.END, "MODULES ĐÃ CHẠY:\n")
        for module in self.scan_results.keys():
            txt.insert(tk.END, f"  ✅ {module.upper()}\n")

        # Critical findings
        if self.analysis_results.get("critical_findings"):
            txt.insert(tk.END, "\n🚨 CRITICAL FINDINGS:\n")
            for finding in self.analysis_results.get("critical_findings"):
                txt.insert(tk.END, f"  ⚠️ {finding}\n")

    def display_network_results(self):
        """Hiển thị kết quả network"""
        txt = self.network_text
        results = self.scan_results.get("network", {}).get("scans", {})

        # TCPView
        tcp = results.get("tcpview", {})
        txt.insert(tk.END, f"=== TCP/UDP CONNECTIONS ===\n")
        txt.insert(tk.END, f"Total connections: {len(tcp.get('connections', []))}\n")
        txt.insert(tk.END, f"Suspicious: {len(tcp.get('suspicious_connections', []))}\n")
        txt.insert(tk.END, f"Listening ports: {len(tcp.get('listening_ports', []))}\n")
        txt.insert(tk.END, f"Suspicious ports: {len(tcp.get('suspicious_ports', []))}\n\n")

        if tcp.get("suspicious_connections"):
            txt.insert(tk.END, "⚠️ SUSPICIOUS CONNECTIONS:\n")
            for conn in tcp.get("suspicious_connections", [])[:10]:
                txt.insert(tk.END, f"  • {conn.get('foreign_address')} (PID: {conn.get('pid')})\n")

        # DNS
        txt.insert(tk.END, "\n=== DNS CACHE ===\n")
        dns = results.get("dns_cache", {})
        txt.insert(tk.END, f"Total entries: {len(dns.get('entries', []))}\n")
        txt.insert(tk.END, f"Suspicious domains: {len(dns.get('suspicious_domains', []))}\n\n")

        if dns.get("suspicious_domains"):
            txt.insert(tk.END, "⚠️ SUSPICIOUS DOMAINS:\n")
            for domain in dns.get("suspicious_domains", [])[:10]:
                txt.insert(tk.END, f"  • {domain.get('domain')}\n")
                txt.insert(tk.END, f"    Reason: {domain.get('reason')}\n")

    def display_process_results(self):
        """Hiển thị kết quả process"""
        txt = self.process_text
        results = self.scan_results.get("process", {}).get("scans", {})

        # Processes
        pslist = results.get("pslist", {})
        txt.insert(tk.END, f"=== PROCESS ANALYSIS ===\n")
        txt.insert(tk.END, f"Total processes: {len(pslist.get('processes', []))}\n")
        txt.insert(tk.END, f"Suspicious: {len(pslist.get('suspicious_processes', []))}\n\n")

        if pslist.get("suspicious_processes"):
            txt.insert(tk.END, "⚠️ SUSPICIOUS PROCESSES:\n")
            for proc in pslist.get("suspicious_processes", [])[:10]:
                txt.insert(tk.END, f"  • {proc.get('name')} (PID: {proc.get('pid')})\n")
                txt.insert(tk.END, f"    Reasons: {', '.join(proc.get('reasons', []))}\n")

        # CPU
        txt.insert(tk.END, "\n=== HIGH CPU USAGE ===\n")
        cpu = results.get("cpu_usage", {})
        txt.insert(tk.END, f"High CPU processes: {len(cpu.get('high_cpu_processes', []))}\n")
        txt.insert(tk.END, f"Suspicious: {len(cpu.get('suspicious_high_cpu', []))}\n\n")

        if cpu.get("suspicious_high_cpu"):
            txt.insert(tk.END, "⚠️ POSSIBLE CRYPTOMINERS:\n")
            for proc in cpu.get("suspicious_high_cpu", [])[:5]:
                txt.insert(tk.END, f"  • {proc.get('name')}: {proc.get('cpu_percent')}%\n")

    def display_registry_results(self):
        """Hiển thị kết quả registry"""
        txt = self.registry_text
        results = self.scan_results.get("registry", {}).get("scans", {})

        # Persistence
        pers = results.get("persistence", {})
        txt.insert(tk.END, f"=== REGISTRY PERSISTENCE ===\n")
        txt.insert(tk.END, f"Total entries: {len(pers.get('entries', []))}\n")
        txt.insert(tk.END, f"Suspicious: {len(pers.get('suspicious_entries', []))}\n\n")

        if pers.get("suspicious_entries"):
            txt.insert(tk.END, "⚠️ SUSPICIOUS PERSISTENCE:\n")
            for entry in pers.get("suspicious_entries", [])[:10]:
                txt.insert(tk.END, f"  • {entry.get('name')}\n")
                txt.insert(tk.END, f"    Key: {entry.get('key')}\n")
                txt.insert(tk.END, f"    Data: {entry.get('data')}\n")

        # IFEO
        txt.insert(tk.END, "\n=== IFEO ENTRIES ===\n")
        ifeo = results.get("ifeo", {})
        txt.insert(tk.END, f"Total: {len(ifeo.get('entries', []))}\n")
        txt.insert(tk.END, f"Suspicious: {len(ifeo.get('suspicious_entries', []))}\n\n")

        if ifeo.get("suspicious_entries"):
            txt.insert(tk.END, "🚨 IFEO HIJACKING:\n")
            for entry in ifeo.get("suspicious_entries", []):
                txt.insert(tk.END, f"  • Target: {entry.get('target')}\n")
                txt.insert(tk.END, f"    Debugger: {entry.get('debugger')}\n")

        # AppInit
        txt.insert(tk.END, "\n=== APPINIT_DLLS ===\n")
        appinit = results.get("appinit", {})
        txt.insert(tk.END, f"Enabled: {appinit.get('enabled', False)}\n")
        txt.insert(tk.END, f"DLLs: {', '.join(appinit.get('dlls', []))}\n")

        if appinit.get("enabled") and appinit.get("dlls"):
            txt.insert(tk.END, "\n🚨 APPINIT_DLLS ARE ENABLED! HIGH RISK!\n")

    def display_disk_results(self):
        """Hiển thị kết quả disk"""
        txt = self.disk_text
        results = self.scan_results.get("disk", {}).get("scans", {})

        # RANSOMWARE
        ransomware = results.get("ransomware", {})
        txt.insert(tk.END, f"=== RANSOMWARE SCAN ===\n")
        txt.insert(tk.END, f"Risk Level: {ransomware.get('risk_level', 'UNKNOWN')}\n")
        txt.insert(tk.END, f"Encrypted files: {len(ransomware.get('ransomware_indicators', []))}\n")
        txt.insert(tk.END, f"Ransom notes: {len(ransomware.get('ransom_notes', []))}\n\n")

        if ransomware.get("risk_level") == "CRITICAL":
            txt.insert(tk.END, "🚨🚨🚨 RANSOMWARE DETECTED! 🚨🚨🚨\n\n")
            txt.insert(tk.END, "IMMEDIATE ACTIONS:\n")
            txt.insert(tk.END, "1. DISCONNECT NETWORK NOW!\n")
            txt.insert(tk.END, "2. DO NOT TURN OFF COMPUTER\n")
            txt.insert(tk.END, "3. Screenshot ransom note\n")
            txt.insert(tk.END, "4. Identify variant: id-ransomware.malwarehunterteam.com\n")
            txt.insert(tk.END, "5. Find decryptor: nomoreransom.org\n\n")

            txt.insert(tk.END, "Encrypted files:\n")
            for indicator in ransomware.get("ransomware_indicators", [])[:10]:
                txt.insert(tk.END, f"  • {indicator.get('path')}\n")

        # ADS
        txt.insert(tk.END, "\n=== ALTERNATE DATA STREAMS ===\n")
        ads = results.get("streams", {})
        txt.insert(tk.END, f"Total ADS: {len(ads.get('streams', []))}\n")
        txt.insert(tk.END, f"Suspicious: {len(ads.get('suspicious_streams', []))}\n\n")

        if ads.get("suspicious_streams"):
            txt.insert(tk.END, "⚠️ SUSPICIOUS ADS:\n")
            for stream in ads.get("suspicious_streams", [])[:10]:
                txt.insert(tk.END, f"  • {stream.get('file')}:{stream.get('stream')}\n")

    def display_threats(self):
        """Hiển thị mối đe dọa"""
        txt = self.threat_text
        threats = self.analysis_results.get("threats", [])

        if not threats:
            txt.insert(tk.END, "\n✅ KHÔNG PHÁT HIỆN MỐI ĐE DỌA NGHIÊM TRỌNG!\n\n")
            txt.insert(tk.END, "Hệ thống của bạn có vẻ an toàn.\n")
            txt.insert(tk.END, "Tuy nhiên, vẫn nên thực hiện các biện pháp phòng ngừa.\n")
            return

        txt.insert(tk.END, f"⚠️ PHÁT HIỆN {len(threats)} MỐI ĐE DỌA\n\n")

        for i, threat in enumerate(threats[:20], 1):
            severity = threat.get("severity", "unknown").upper()
            txt.insert(tk.END, f"[{i}] {severity}: {threat.get('title')}\n")
            txt.insert(tk.END, f"Type: {threat.get('type')}\n")

            threat_info = threat.get("threat_info", {})
            if threat_info:
                txt.insert(tk.END, f"Description: {threat_info.get('description', 'N/A')}\n")

            txt.insert(tk.END, "\n" + "-"*60 + "\n\n")

    def display_remediation(self):
        """Hiển thị hướng dẫn xử lý"""
        txt = self.remedy_text
        threats = self.analysis_results.get("threats", [])

        if not threats:
            txt.insert(tk.END, "\n✅ Không có mối đe dọa cần xử lý!\n\n")
            return

        txt.insert(tk.END, "🔧 HƯỚNG DẪN XỬ LÝ CHI TIẾT\n")
        txt.insert(tk.END, "="*60 + "\n\n")

        txt.insert(tk.END, "⚠️ LƯU Ý QUAN TRỌNG:\n")
        txt.insert(tk.END, "• BACKUP dữ liệu trước khi thực hiện bất kỳ thay đổi nào\n")
        txt.insert(tk.END, "• XÁC MINH kỹ trước khi xóa file\n")
        txt.insert(tk.END, "• THAM KHẢO chuyên gia nếu không chắc chắn\n\n")

        for i, threat in enumerate(threats[:10], 1):
            threat_info = threat.get("threat_info", {})
            if not threat_info:
                continue

            txt.insert(tk.END, f"\n[{i}] {threat.get('title')}\n")
            txt.insert(tk.END, "-"*60 + "\n\n")

            remediation = threat_info.get("remediation", [])
            for step in remediation:
                step_num = step.get("step", 0)
                action = step.get("action", "")
                details = step.get("details", [])
                warning = step.get("warning", "")

                txt.insert(tk.END, f"BƯỚC {step_num}: {action}\n")
                for detail in details:
                    txt.insert(tk.END, f"  • {detail}\n")

                if warning:
                    txt.insert(tk.END, f"\n  ⚠️ CẢNH BÁO: {warning}\n")

                txt.insert(tk.END, "\n")

            txt.insert(tk.END, "="*60 + "\n")

    def show_completion_dialog(self):
        """Hiển thị dialog hoàn thành"""
        risk = self.analysis_results.get("overall_risk", "unknown").upper()
        threat_count = sum(self.analysis_results.get("threat_count", {}).values())

        msg = f"Quét hoàn thành!\n\n"
        msg += f"Mức rủi ro: {risk}\n"
        msg += f"Tổng mối đe dọa: {threat_count}\n\n"

        if risk == "CRITICAL":
            msg += "🚨 PHÁT HIỆN MỐI ĐE DỌA NGHIÊM TRỌNG!\n"
            msg += "Vui lòng xem tab 'Mối Đe Dọa' và 'Xử Lý' để biết chi tiết."
            messagebox.showwarning("Hoàn Thành - CẢNH BÁO", msg)
        else:
            msg += "Xem chi tiết trong các tabs bên phải."
            messagebox.showinfo("Hoàn Thành", msg)

    def stop_scan(self):
        """Dừng quét"""
        messagebox.showinfo("Thông báo", "Tính năng dừng quét đang được phát triển")

    def gen_html(self):
        """Tạo báo cáo HTML"""
        if not self.scan_results or not self.analysis_results:
            messagebox.showwarning("Cảnh báo", "Chưa có kết quả quét!")
            return

        try:
            # Combine all results for report
            combined_results = self.scan_results.copy()
            combined_results["analysis"] = self.analysis_results

            report_path = self.reporter.generate_html_report(
                combined_results,
                self.analysis_results
            )

            response = messagebox.askyesno(
                "Thành công",
                f"Đã tạo báo cáo HTML:\n{report_path}\n\nMở báo cáo?"
            )

            if response:
                webbrowser.open(f"file:///{os.path.abspath(report_path)}")

        except Exception as e:
            messagebox.showerror("Lỗi", f"Không thể tạo báo cáo:\n{str(e)}")

    def gen_text(self):
        """Tạo báo cáo text"""
        if not self.scan_results or not self.analysis_results:
            messagebox.showwarning("Cảnh báo", "Chưa có kết quả quét!")
            return

        try:
            combined_results = self.scan_results.copy()
            report_path = self.reporter.generate_text_report(
                combined_results,
                self.analysis_results
            )

            response = messagebox.askyesno(
                "Thành công",
                f"Đã tạo báo cáo Text:\n{report_path}\n\nMở thư mục?"
            )

            if response:
                os.startfile(os.path.dirname(report_path))

        except Exception as e:
            messagebox.showerror("Lỗi", f"Không thể tạo báo cáo:\n{str(e)}")

    # ==================== VIRUS SCANNER METHODS ====================

    def virus_quick_scan(self):
        """Quét virus nhanh"""
        if self.scan_running:
            messagebox.showwarning("Cảnh báo", "Đang có quét khác đang chạy!")
            return

        self.virus_text.delete(1.0, tk.END)
        self.virus_text.insert(tk.END, "🦠 BẮT ĐẦU QUÉT VIRUS NHANH...\n")
        self.virus_text.insert(tk.END, "="*60 + "\n\n")

        self.scan_running = True
        self.progress.start()

        thread = threading.Thread(target=self._run_virus_quick_scan)
        thread.daemon = True
        thread.start()

    def _run_virus_quick_scan(self):
        """Chạy quét virus nhanh trong thread"""
        try:
            def callback(status, msg):
                self.virus_text.insert(tk.END, f"[{status}] {msg}\n")
                self.virus_text.see(tk.END)
                self.root.update_idletasks()

            self.virus_scan_results = self.virus_scanner.quick_scan(callback=callback)
            self._display_virus_results()

        except Exception as e:
            self.virus_text.insert(tk.END, f"\n❌ LỖI: {str(e)}\n")
        finally:
            self.scan_running = False
            self.progress.stop()
            if self.virus_scan_results and self.virus_scan_results.get("infected_files"):
                self.virus_quarantine_btn.config(state='normal')

    def virus_full_scan(self):
        """Quét virus toàn diện"""
        if self.scan_running:
            messagebox.showwarning("Cảnh báo", "Đang có quét khác đang chạy!")
            return

        response = messagebox.askyesno(
            "Xác nhận",
            "Quét toàn diện có thể mất 30-60 phút.\nBạn có muốn tiếp tục?"
        )
        if not response:
            return

        self.virus_text.delete(1.0, tk.END)
        self.virus_text.insert(tk.END, "🦠 BẮT ĐẦU QUÉT VIRUS TOÀN DIỆN...\n")
        self.virus_text.insert(tk.END, "="*60 + "\n\n")

        self.scan_running = True
        self.progress.start()

        thread = threading.Thread(target=self._run_virus_full_scan)
        thread.daemon = True
        thread.start()

    def _run_virus_full_scan(self):
        """Chạy quét virus toàn diện trong thread"""
        try:
            def callback(status, msg):
                self.virus_text.insert(tk.END, f"[{status}] {msg}\n")
                self.virus_text.see(tk.END)
                self.root.update_idletasks()

            self.virus_scan_results = self.virus_scanner.full_system_scan(callback=callback)
            self._display_virus_results()

        except Exception as e:
            self.virus_text.insert(tk.END, f"\n❌ LỖI: {str(e)}\n")
        finally:
            self.scan_running = False
            self.progress.stop()
            if self.virus_scan_results and (
                self.virus_scan_results.get("infected_files") or 
                self.virus_scan_results.get("all_infected_files")
            ):
                self.virus_quarantine_btn.config(state='normal')

    def virus_custom_scan(self):
        """Quét virus thư mục tùy chọn"""
        if self.scan_running:
            messagebox.showwarning("Cảnh báo", "Đang có quét khác đang chạy!")
            return

        directory = filedialog.askdirectory(title="Chọn thư mục cần quét virus")
        if not directory:
            return

        self.virus_text.delete(1.0, tk.END)
        self.virus_text.insert(tk.END, f"🦠 QUÉT VIRUS THƯ MỤC: {directory}\n")
        self.virus_text.insert(tk.END, "="*60 + "\n\n")

        self.scan_running = True
        self.progress.start()

        thread = threading.Thread(target=self._run_virus_custom_scan, args=(directory,))
        thread.daemon = True
        thread.start()

    def _run_virus_custom_scan(self, directory):
        """Chạy quét virus thư mục trong thread"""
        try:
            def callback(current, total, file_path, result):
                status = "🔴" if result.get("status") == "infected" else "✅"
                self.virus_text.insert(tk.END, f"[{current}/{total}] {status} {Path(file_path).name}\n")
                self.virus_text.see(tk.END)
                self.root.update_idletasks()

            self.virus_scan_results = self.virus_scanner.scan_directory(
                directory, 
                recursive=True, 
                deep_scan=True,
                callback=callback
            )
            self._display_virus_results()

        except Exception as e:
            self.virus_text.insert(tk.END, f"\n❌ LỖI: {str(e)}\n")
        finally:
            self.scan_running = False
            self.progress.stop()
            if self.virus_scan_results and self.virus_scan_results.get("infected_files"):
                self.virus_quarantine_btn.config(state='normal')

    def _display_virus_results(self):
        """Hiển thị kết quả quét virus"""
        txt = self.virus_text
        results = self.virus_scan_results

        txt.insert(tk.END, "\n" + "="*60 + "\n")
        txt.insert(tk.END, "📊 KẾT QUẢ QUÉT VIRUS\n")
        txt.insert(tk.END, "="*60 + "\n\n")

        # Summary
        summary = results.get("summary", {})
        infected_files = results.get("infected_files", []) or results.get("all_infected_files", [])

        txt.insert(tk.END, f"📁 Tổng file đã quét: {results.get('files_scanned', 'N/A')}\n")
        txt.insert(tk.END, f"🦠 File nhiễm virus: {len(infected_files)}\n")
        txt.insert(tk.END, f"🔴 Critical: {summary.get('critical', 0)}\n")
        txt.insert(tk.END, f"🟠 High: {summary.get('high', 0)}\n")
        txt.insert(tk.END, f"🟡 Medium: {summary.get('medium', 0)}\n")
        txt.insert(tk.END, f"🔵 Low: {summary.get('low', 0)}\n\n")

        if infected_files:
            txt.insert(tk.END, "🚨 DANH SÁCH FILE NHIỄM VIRUS:\n")
            txt.insert(tk.END, "-"*60 + "\n\n")

            for i, file_info in enumerate(infected_files[:50], 1):
                risk = file_info.get("risk_level", "unknown").upper()
                risk_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}.get(risk, "⚪")

                txt.insert(tk.END, f"[{i}] {risk_icon} {risk}\n")
                txt.insert(tk.END, f"    📄 File: {file_info.get('path', 'N/A')}\n")
                txt.insert(tk.END, f"    📏 Size: {file_info.get('size', 0)} bytes\n")

                for threat in file_info.get("threats", [])[:3]:
                    txt.insert(tk.END, f"    ⚠️ {threat.get('name', 'Unknown')}: {threat.get('details', '')[:100]}\n")

                txt.insert(tk.END, "\n")

            if len(infected_files) > 50:
                txt.insert(tk.END, f"\n... và {len(infected_files) - 50} file khác\n")

            txt.insert(tk.END, "\n" + "="*60 + "\n")
            txt.insert(tk.END, "💡 Nhấn 'Cách Ly Tất Cả' để di chuyển các file nguy hiểm vào quarantine\n")
        else:
            txt.insert(tk.END, "✅ KHÔNG PHÁT HIỆN VIRUS!\n")
            txt.insert(tk.END, "Hệ thống của bạn có vẻ an toàn.\n")

    def quarantine_all_threats(self):
        """Cách ly tất cả threats đã phát hiện"""
        if not self.virus_scan_results:
            messagebox.showwarning("Cảnh báo", "Chưa có kết quả quét!")
            return

        infected_files = (
            self.virus_scan_results.get("infected_files", []) or 
            self.virus_scan_results.get("all_infected_files", [])
        )

        if not infected_files:
            messagebox.showinfo("Thông báo", "Không có file nào cần cách ly!")
            return

        response = messagebox.askyesno(
            "Xác nhận cách ly",
            f"Bạn có muốn cách ly {len(infected_files)} file nghi ngờ?\n\n"
            "Các file sẽ được di chuyển vào thư mục quarantine và vô hiệu hóa."
        )

        if not response:
            return

        self.virus_text.insert(tk.END, "\n" + "="*60 + "\n")
        self.virus_text.insert(tk.END, "🔒 BẮT ĐẦU CÁCH LY...\n")
        self.virus_text.insert(tk.END, "="*60 + "\n\n")

        quarantine_results = self.virus_scanner.auto_quarantine_threats(
            self.virus_scan_results, 
            min_severity="medium"
        )

        self.virus_text.insert(tk.END, f"✅ Đã xử lý: {quarantine_results['files_processed']} file\n")
        self.virus_text.insert(tk.END, f"🔒 Đã cách ly: {quarantine_results['files_quarantined']} file\n")
        self.virus_text.insert(tk.END, f"❌ Thất bại: {quarantine_results['files_failed']} file\n\n")

        for detail in quarantine_results.get("details", [])[:20]:
            if detail.get("success"):
                self.virus_text.insert(tk.END, f"  ✅ {Path(detail['original_path']).name}\n")
            else:
                self.virus_text.insert(tk.END, f"  ❌ {Path(detail['original_path']).name}: {detail.get('error')}\n")

        self.virus_text.see(tk.END)
        self.refresh_quarantine()

        messagebox.showinfo(
            "Hoàn thành",
            f"Đã cách ly {quarantine_results['files_quarantined']} file.\n"
            "Xem tab 'Cách Ly' để quản lý."
        )

    def refresh_quarantine(self):
        """Làm mới danh sách quarantine"""
        # Clear existing items
        for item in self.quarantine_tree.get_children():
            self.quarantine_tree.delete(item)

        # Load quarantine list
        quarantine_files = self.virus_scanner.list_quarantine()

        for entry in quarantine_files:
            if entry.get("exists", False):
                q_path = Path(entry.get("quarantine_path", ""))
                self.quarantine_tree.insert('', 'end', values=(
                    q_path.name,
                    entry.get("original_path", "N/A"),
                    entry.get("timestamp", "N/A")[:19],
                    str(entry.get("threat_info", []))[:50]
                ))

    def restore_selected(self):
        """Khôi phục file đã chọn từ quarantine"""
        selected = self.quarantine_tree.selection()
        if not selected:
            messagebox.showwarning("Cảnh báo", "Vui lòng chọn file cần khôi phục!")
            return

        response = messagebox.askyesno(
            "Xác nhận",
            "⚠️ CẢNH BÁO: File này có thể chứa virus!\n\n"
            "Bạn có chắc muốn khôi phục?"
        )

        if not response:
            return

        for item in selected:
            values = self.quarantine_tree.item(item, 'values')
            quarantine_name = values[0]

            result = self.virus_scanner.restore_file(quarantine_name)
            if result["success"]:
                messagebox.showinfo("Thành công", f"Đã khôi phục: {result['restored_path']}")
            else:
                messagebox.showerror("Lỗi", f"Không thể khôi phục: {result['error']}")

        self.refresh_quarantine()

    def delete_selected(self):
        """Xóa vĩnh viễn file đã chọn"""
        selected = self.quarantine_tree.selection()
        if not selected:
            messagebox.showwarning("Cảnh báo", "Vui lòng chọn file cần xóa!")
            return

        response = messagebox.askyesno(
            "Xác nhận xóa vĩnh viễn",
            f"Bạn có chắc muốn XÓA VĨNH VIỄN {len(selected)} file?\n\n"
            "Hành động này không thể hoàn tác!"
        )

        if not response:
            return

        deleted = 0
        for item in selected:
            values = self.quarantine_tree.item(item, 'values')
            quarantine_name = values[0]

            result = self.virus_scanner.delete_quarantined(quarantine_name)
            if result["success"]:
                deleted += 1

        messagebox.showinfo("Hoàn thành", f"Đã xóa {deleted} file.")
        self.refresh_quarantine()


def main():
    """Main function"""
    root = tk.Tk()
    app = SecurityScannerGUI_V2(root)
    root.mainloop()


if __name__ == "__main__":
    main()
