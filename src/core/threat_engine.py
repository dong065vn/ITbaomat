"""
Threat Analysis Engine - Analyzes scan results and provides recommendations
"""

from datetime import datetime
from typing import Dict, List
from ..data.threat_db import THREAT_DATABASE
from ..utils.logger import get_logger


class ThreatEngine:
    """Analyzes scan results and identifies threats"""
    
    def __init__(self):
        self.logger = get_logger("threat_engine")
        self.threat_db = THREAT_DATABASE
    
    def analyze(self, module_results: Dict) -> Dict:
        """
        Analyze all module results
        
        Args:
            module_results: Results from all analyzers
            
        Returns:
            Comprehensive threat analysis
        """
        analysis = {
            "timestamp": datetime.now().isoformat(),
            "overall_risk": "low",
            "threat_count": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "threats": [],
            "critical_findings": [],
            "recommendations": [],
            "immediate_actions": []
        }
        
        # Analyze each module
        for module_name, results in module_results.items():
            if module_name == "network":
                self._analyze_network(results, analysis)
            elif module_name == "process":
                self._analyze_process(results, analysis)
            elif module_name == "registry":
                self._analyze_registry(results, analysis)
            elif module_name == "disk":
                self._analyze_disk(results, analysis)
            elif module_name == "virus":
                self._analyze_virus(results, analysis)
        
        # Determine overall risk
        self._calculate_overall_risk(analysis)
        
        # Generate recommendations
        self._generate_recommendations(analysis)
        
        return analysis
    
    def _analyze_network(self, results: Dict, analysis: Dict):
        """Analyze network scan results"""
        scans = results.get("scans", {})
        
        # Suspicious connections
        connections = scans.get("connections", {})
        for conn in connections.get("suspicious", []):
            self._add_threat(analysis, {
                "type": "c2_connection",
                "severity": "critical",
                "title": f"Suspicious connection: {conn.get('foreign_address')}",
                "details": conn,
                "module": "network"
            })
        
        # Suspicious ports
        for port in connections.get("suspicious_ports", []):
            self._add_threat(analysis, {
                "type": "backdoor_listening",
                "severity": "critical",
                "title": f"Suspicious port {port.get('port')}: {port.get('description')}",
                "details": port,
                "module": "network"
            })
        
        # Firewall disabled
        firewall = scans.get("firewall", {})
        if not firewall.get("firewall_enabled", True):
            self._add_threat(analysis, {
                "type": "firewall_disabled",
                "severity": "critical",
                "title": "Windows Firewall is DISABLED",
                "module": "network"
            })
            analysis["critical_findings"].append("Firewall disabled")
        
        # Suspicious DNS
        dns = scans.get("dns_cache", {})
        for domain in dns.get("suspicious", []):
            self._add_threat(analysis, {
                "type": "dns_tunneling",
                "severity": "high",
                "title": f"Suspicious domain: {domain.get('name')}",
                "details": domain,
                "module": "network"
            })
    
    def _analyze_process(self, results: Dict, analysis: Dict):
        """Analyze process scan results"""
        scans = results.get("scans", {})
        
        # Suspicious processes
        processes = scans.get("processes", {})
        for proc in processes.get("suspicious", []):
            self._add_threat(analysis, {
                "type": "process_injection",
                "severity": "critical",
                "title": f"Suspicious process: {proc.get('name')}",
                "details": proc,
                "module": "process"
            })
        
        # High CPU (cryptominer)
        cpu = scans.get("cpu_usage", {})
        for proc in cpu.get("suspicious", []):
            self._add_threat(analysis, {
                "type": "cryptominer",
                "severity": "high",
                "title": f"Possible cryptominer: {proc.get('name')} ({proc.get('cpu_percent')}%)",
                "details": proc,
                "module": "process"
            })
    
    def _analyze_registry(self, results: Dict, analysis: Dict):
        """Analyze registry scan results"""
        scans = results.get("scans", {})
        
        # Persistence
        persistence = scans.get("persistence", {})
        for entry in persistence.get("suspicious", []):
            self._add_threat(analysis, {
                "type": "registry_persistence",
                "severity": "high",
                "title": f"Registry persistence: {entry.get('name')}",
                "details": entry,
                "module": "registry"
            })
        
        # IFEO hijacking
        ifeo = scans.get("ifeo", {})
        for entry in ifeo.get("suspicious", []):
            self._add_threat(analysis, {
                "type": "ifeo_hijack",
                "severity": "critical",
                "title": f"IFEO hijack: {entry.get('target')}",
                "details": entry,
                "module": "registry"
            })
            analysis["critical_findings"].append("IFEO hijacking detected")
        
        # AppInit DLLs
        appinit = scans.get("appinit", {})
        if appinit.get("enabled") and appinit.get("dlls"):
            self._add_threat(analysis, {
                "type": "appinit_dlls",
                "severity": "critical",
                "title": "AppInit_DLLs enabled with DLLs configured",
                "details": appinit,
                "module": "registry"
            })
    
    def _analyze_disk(self, results: Dict, analysis: Dict):
        """Analyze disk scan results"""
        scans = results.get("scans", {})
        
        # Ransomware
        ransomware = scans.get("ransomware", {})
        if ransomware.get("risk_level") == "CRITICAL":
            self._add_threat(analysis, {
                "type": "ransomware_detected",
                "severity": "critical",
                "title": "🚨 RANSOMWARE DETECTED! 🚨",
                "details": ransomware,
                "module": "disk"
            })
            analysis["critical_findings"].append("RANSOMWARE INFECTION")
            analysis["immediate_actions"].append({
                "priority": 1,
                "action": "DISCONNECT FROM NETWORK IMMEDIATELY",
                "reason": "Prevent further encryption and data exfiltration"
            })
        
        # Mass modification
        recent = scans.get("recent_files", {})
        if recent.get("mass_modification"):
            self._add_threat(analysis, {
                "type": "mass_file_modification",
                "severity": "critical",
                "title": "Mass file modification detected",
                "details": recent,
                "module": "disk"
            })
            analysis["critical_findings"].append("Mass file modification")
        
        # Suspicious ADS
        ads = scans.get("ads", {})
        for stream in ads.get("suspicious", []):
            self._add_threat(analysis, {
                "type": "ads_malware",
                "severity": "high",
                "title": f"Suspicious ADS: {stream.get('file')}",
                "details": stream,
                "module": "disk"
            })
    
    def _analyze_virus(self, results: Dict, analysis: Dict):
        """Analyze virus scan results"""
        scans = results.get("scans", {})
        
        file_scan = scans.get("file_scan", {})
        for infected in file_scan.get("infected_files", []):
            severity = infected.get("risk_level", "medium")
            self._add_threat(analysis, {
                "type": "malware_detected",
                "severity": severity,
                "title": f"Malware: {infected.get('path')}",
                "details": infected,
                "module": "virus"
            })
    
    def _add_threat(self, analysis: Dict, threat: Dict):
        """Add threat to analysis"""
        severity = threat.get("severity", "medium")
        
        # Get threat info from database
        threat_type = threat.get("type")
        if threat_type in self.threat_db:
            threat["threat_info"] = self.threat_db[threat_type]
        
        analysis["threats"].append(threat)
        analysis["threat_count"][severity] = analysis["threat_count"].get(severity, 0) + 1
    
    def _calculate_overall_risk(self, analysis: Dict):
        """Calculate overall risk level"""
        counts = analysis["threat_count"]
        
        if counts["critical"] > 0:
            analysis["overall_risk"] = "critical"
        elif counts["high"] > 5:
            analysis["overall_risk"] = "high"
        elif counts["high"] > 0:
            analysis["overall_risk"] = "medium"
        else:
            analysis["overall_risk"] = "low"
    
    def _generate_recommendations(self, analysis: Dict):
        """Generate security recommendations"""
        analysis["recommendations"] = [
            "Keep Windows and all software updated",
            "Use antivirus with real-time protection",
            "Enable Windows Defender or equivalent",
            "Only install software from trusted sources",
            "Backup important data regularly (3-2-1 rule)",
            "Use strong passwords and enable 2FA",
            "Run security scans periodically"
        ]
        
        # Add specific recommendations based on findings
        if analysis["overall_risk"] in ["critical", "high"]:
            analysis["recommendations"].insert(0, "⚠️ IMMEDIATE ACTION REQUIRED - Review threats above")
    
    def get_remediation(self, threat_type: str) -> Dict:
        """Get remediation guide for threat type"""
        return self.threat_db.get(threat_type, {
            "name": "Unknown Threat",
            "severity": "unknown",
            "description": "No information available",
            "remediation": [],
            "prevention": []
        })
