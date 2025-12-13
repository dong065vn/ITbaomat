"""
Network Analyzer - Detect malicious connections, C&C, data exfiltration
"""

import subprocess
from typing import Dict, List, Optional
from .base import BaseAnalyzer, SuspiciousPatterns


class NetworkAnalyzer(BaseAnalyzer):
    """Network security analyzer"""
    
    ANALYZER_NAME = "network"
    ANALYZER_DESCRIPTION = "Network connection and traffic analyzer"
    
    # Extended suspicious ports
    SUSPICIOUS_PORTS = {
        **SuspiciousPatterns.SUSPICIOUS_PORTS,
        8080: "Proxy / Web backdoor",
        3389: "RDP (check if expected)",
        22: "SSH (check if expected)",
        23: "Telnet (insecure)",
        135: "RPC (WannaCry target)",
        139: "NetBIOS",
        445: "SMB (ransomware target)",
        3306: "MySQL (should not be exposed)",
        5432: "PostgreSQL (should not be exposed)",
        1433: "MSSQL (should not be exposed)",
        27017: "MongoDB (should not be exposed)"
    }
    
    SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club"]
    
    def full_scan(self, **kwargs) -> Dict:
        """Run full network scan / Quét mạng đầy đủ"""
        self.logger.info("Đang bắt đầu quét mạng đầy đủ...")
        
        self._results = {
            "timestamp": self._create_result("full_scan")["timestamp"],
            "scans": {}
        }
        
        # 1. TCP/UDP connections
        self._log_progress(1, 5, "Đang quét kết nối TCP/UDP...")
        self._results["scans"]["connections"] = self._scan_connections()
        
        # 2. DNS Cache
        self._log_progress(2, 5, "Đang phân tích DNS cache...")
        self._results["scans"]["dns_cache"] = self._scan_dns_cache()
        
        # 3. Network shares
        self._log_progress(3, 5, "Đang quét chia sẻ mạng...")
        self._results["scans"]["shares"] = self._scan_shares()
        
        # 4. Firewall rules
        self._log_progress(4, 5, "Đang phân tích quy tắc tường lửa...")
        self._results["scans"]["firewall"] = self._scan_firewall()
        
        # 5. WHOIS for suspicious IPs
        self._log_progress(5, 5, "Đang tra cứu IP đáng ngờ...")
        self._results["scans"]["whois"] = self._lookup_suspicious_ips()
        
        self.logger.info("Quét mạng hoàn tất")
        return self._results
    
    def quick_scan(self, **kwargs) -> Dict:
        """Run quick network scan / Quét mạng nhanh"""
        self.logger.info("Đang bắt đầu quét mạng nhanh...")
        
        self._results = {
            "timestamp": self._create_result("quick_scan")["timestamp"],
            "scans": {}
        }
        
        self._results["scans"]["connections"] = self._scan_connections()
        self._results["scans"]["firewall"] = self._check_firewall_status()
        
        return self._results
    
    def _scan_connections(self) -> Dict:
        """Scan TCP/UDP connections using netstat"""
        result = self._create_result("netstat")
        
        try:
            proc = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True, text=True, timeout=30
            )
            
            if proc.returncode != 0:
                self._add_error(result, "netstat failed")
                return result
            
            lines = proc.stdout.strip().split('\n')
            
            for line in lines[4:]:  # Skip header
                parts = line.split()
                if len(parts) < 5:
                    continue
                
                conn = {
                    "protocol": parts[0],
                    "local_address": parts[1],
                    "foreign_address": parts[2],
                    "state": parts[3] if len(parts) > 3 else "",
                    "pid": parts[-1]
                }
                
                is_suspicious = self._is_suspicious_connection(conn)
                self._add_finding(result, conn, is_suspicious)
                
                # Check listening ports
                if "LISTENING" in conn.get("state", ""):
                    port = self._extract_port(conn["local_address"])
                    if port and port in self.SUSPICIOUS_PORTS:
                        result.setdefault("suspicious_ports", []).append({
                            "port": port,
                            "description": self.SUSPICIOUS_PORTS[port],
                            "pid": conn["pid"]
                        })
            
            result["raw_output"] = proc.stdout
            
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_dns_cache(self) -> Dict:
        """Analyze DNS cache for suspicious domains"""
        result = self._create_result("dns_cache")
        
        try:
            proc = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True, text=True, timeout=30
            )
            
            if proc.returncode != 0:
                self._add_error(result, "ipconfig /displaydns failed")
                return result
            
            current_entry = {}
            for line in proc.stdout.split('\n'):
                line = line.strip()
                
                if "Record Name" in line:
                    if current_entry:
                        is_suspicious = self._is_suspicious_domain(
                            current_entry.get("name", "")
                        )
                        self._add_finding(result, current_entry, is_suspicious)
                    current_entry = {"name": line.split(':', 1)[1].strip()}
                elif "Record Type" in line and current_entry:
                    current_entry["type"] = line.split(':', 1)[1].strip()
                elif "Data" in line and current_entry:
                    current_entry["data"] = line.split(':', 1)[1].strip()
            
            if current_entry:
                is_suspicious = self._is_suspicious_domain(current_entry.get("name", ""))
                self._add_finding(result, current_entry, is_suspicious)
                
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_shares(self) -> Dict:
        """Scan network shares"""
        result = self._create_result("net_share")
        
        try:
            proc = subprocess.run(
                ["net", "share"],
                capture_output=True, text=True, timeout=30
            )
            
            if proc.returncode != 0:
                self._add_error(result, "net share failed")
                return result
            
            lines = proc.stdout.strip().split('\n')
            
            for line in lines[3:]:
                if not line.strip() or line.startswith('-'):
                    continue
                
                parts = line.split()
                if len(parts) >= 2:
                    share = {
                        "name": parts[0],
                        "path": ' '.join(parts[1:])
                    }
                    
                    # Default shares are OK
                    is_suspicious = share["name"].upper() not in [
                        "IPC$", "ADMIN$", "C$", "D$", "PRINT$"
                    ] and SuspiciousPatterns.is_suspicious_path(share["path"])
                    
                    self._add_finding(result, share, is_suspicious)
                    
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _scan_firewall(self) -> Dict:
        """Analyze Windows Firewall rules"""
        result = self._create_result("firewall")
        result["firewall_enabled"] = True
        
        try:
            # Check firewall status
            proc = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles"],
                capture_output=True, text=True, timeout=30
            )
            
            if "State                                 OFF" in proc.stdout:
                result["firewall_enabled"] = False
                self._add_finding(result, {
                    "type": "firewall_disabled",
                    "severity": "critical",
                    "message": "Windows Firewall is OFF - system vulnerable"
                }, is_suspicious=True)
            
            # Get rules (limited)
            proc2 = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
                capture_output=True, text=True, timeout=60
            )
            
            if proc2.returncode == 0:
                rule_blocks = proc2.stdout.split('\n\n')[:50]  # Limit
                for block in rule_blocks:
                    if "Rule Name:" in block:
                        rule = {}
                        for line in block.split('\n'):
                            if ':' in line:
                                key, value = line.split(':', 1)
                                rule[key.strip()] = value.strip()
                        
                        if rule:
                            is_suspicious = self._is_suspicious_firewall_rule(rule)
                            self._add_finding(result, rule, is_suspicious)
                            
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _check_firewall_status(self) -> Dict:
        """Quick firewall status check"""
        result = self._create_result("firewall_status")
        
        try:
            proc = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles", "state"],
                capture_output=True, text=True, timeout=15
            )
            result["enabled"] = "OFF" not in proc.stdout
            result["raw_output"] = proc.stdout
        except Exception as e:
            self._add_error(result, str(e))
        
        return result
    
    def _lookup_suspicious_ips(self) -> List[Dict]:
        """WHOIS lookup for suspicious IPs"""
        results = []
        
        connections = self._results.get("scans", {}).get("connections", {})
        suspicious = connections.get("suspicious", [])[:5]  # Limit to 5
        
        checked_ips = set()
        for conn in suspicious:
            ip = self._extract_ip(conn.get("foreign_address", ""))
            if ip and ip not in checked_ips and not ip.startswith("127."):
                checked_ips.add(ip)
                
                whois_result = self._whois_lookup(ip)
                if whois_result:
                    results.append(whois_result)
        
        return results
    
    def _whois_lookup(self, ip: str) -> Optional[Dict]:
        """Perform WHOIS lookup using Sysinternals whois"""
        success, stdout, stderr = self.sysinternals.run_tool("whois", [ip], timeout=30)
        
        if not success:
            return None
        
        result = {"ip": ip, "info": {}}
        for line in stdout.split('\n'):
            if ':' in line:
                key, value = line.split(':', 1)
                result["info"][key.strip()] = value.strip()
        
        return result
    
    def _is_suspicious_connection(self, conn: Dict) -> bool:
        """Check if connection is suspicious"""
        foreign = conn.get("foreign_address", "")
        
        # Skip localhost
        if "127.0.0.1" in foreign or "0.0.0.0" in foreign:
            return False
        
        # Check port
        port = self._extract_port(foreign)
        if port and port in self.SUSPICIOUS_PORTS:
            return True
        
        return False
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Check if domain is suspicious"""
        domain_lower = domain.lower()
        
        # Check TLD
        if any(domain_lower.endswith(tld) for tld in self.SUSPICIOUS_TLDS):
            return True
        
        # Check for DGA-like domains (long, random)
        if len(domain) > 25 and domain.count('.') < 2:
            return True
        
        return False
    
    def _is_suspicious_firewall_rule(self, rule: Dict) -> bool:
        """Check if firewall rule is suspicious"""
        direction = rule.get("Direction", "")
        action = rule.get("Action", "")
        protocol = rule.get("Protocol", "")
        
        # Inbound allow all is suspicious
        return direction == "In" and action == "Allow" and protocol == "Any"
    
    @staticmethod
    def _extract_ip(address: str) -> Optional[str]:
        """Extract IP from address:port string"""
        if ':' in address:
            return address.rsplit(':', 1)[0]
        return address if address else None
    
    @staticmethod
    def _extract_port(address: str) -> Optional[int]:
        """Extract port from address:port string"""
        if ':' in address:
            try:
                return int(address.rsplit(':', 1)[1])
            except ValueError:
                pass
        return None
