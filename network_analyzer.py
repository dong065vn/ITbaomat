"""
Module phân tích mạng chuyên sâu
Phát hiện kết nối độc hại, C&C servers, data exfiltration
"""

import subprocess
import json
import re
from typing import Dict, List, Tuple, Optional
from datetime import datetime
from pathlib import Path
import socket


class NetworkAnalyzer:
    def __init__(self, sysinternals_path: str = "./SysinternalsSuite"):
        """
        Khởi tạo Network Analyzer

        Args:
            sysinternals_path: Đường dẫn đến Sysinternals Suite
        """
        self.sysinternals_path = Path(sysinternals_path)
        self.suspicious_ports = {
            # Common malware ports
            4444: "Metasploit default",
            5555: "Android Debug Bridge / Backdoor",
            6666: "IRC Backdoor",
            6667: "IRC",
            6668: "IRC",
            6669: "IRC",
            31337: "Back Orifice",
            12345: "NetBus",
            27374: "SubSeven",
            1337: "ELITE ports / Backdoor",
            8080: "Proxy / Web backdoor",
            3389: "RDP (cần kiểm tra)",
            22: "SSH (cần kiểm tra)",
            23: "Telnet (không an toàn)",
            135: "RPC (target của WannaCry)",
            139: "NetBIOS",
            445: "SMB (target của nhiều ransomware)",
            3306: "MySQL (không nên expose)",
            5432: "PostgreSQL (không nên expose)",
            1433: "MSSQL (không nên expose)",
            27017: "MongoDB (không nên expose)"
        }

        self.suspicious_ips = [
            # Example suspicious IP ranges (cần update thường xuyên)
            "0.0.0.0",
            "127.0.0.1",  # Localhost - OK nhưng cần kiểm tra
        ]

        self.known_good_processes = [
            "svchost.exe",
            "chrome.exe",
            "firefox.exe",
            "msedge.exe",
            "explorer.exe",
            "system",
            "teams.exe",
            "slack.exe",
            "discord.exe",
            "spotify.exe",
        ]

    def run_tcpview(self, export_csv: bool = True) -> Dict:
        """
        Chạy TCPView để xem kết nối TCP/UDP

        Args:
            export_csv: Export ra CSV hay không

        Returns:
            Dictionary chứa kết quả
        """
        # TCPView GUI không có CLI, dùng lệnh netstat thay thế
        # và kết hợp với Process Explorer
        result = {
            "tool": "tcpview",
            "timestamp": datetime.now().isoformat(),
            "connections": [],
            "suspicious_connections": [],
            "listening_ports": [],
            "suspicious_ports": []
        }

        try:
            # Sử dụng netstat thay vì TCPView GUI
            cmd = ["netstat", "-ano"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')

                for line in lines[4:]:  # Skip header
                    parts = line.split()
                    if len(parts) >= 5:
                        proto = parts[0]
                        local_addr = parts[1]
                        foreign_addr = parts[2]
                        state = parts[3] if len(parts) > 3 else ""
                        pid = parts[-1]

                        connection = {
                            "protocol": proto,
                            "local_address": local_addr,
                            "foreign_address": foreign_addr,
                            "state": state,
                            "pid": pid
                        }

                        result["connections"].append(connection)

                        # Kiểm tra suspicious
                        if self._is_suspicious_connection(connection):
                            result["suspicious_connections"].append(connection)

                        # Kiểm tra listening ports
                        if "LISTENING" in state:
                            port = self._extract_port(local_addr)
                            if port and port in self.suspicious_ports:
                                result["suspicious_ports"].append({
                                    "port": port,
                                    "description": self.suspicious_ports[port],
                                    "pid": pid,
                                    "connection": connection
                                })

                            if port:
                                result["listening_ports"].append({
                                    "port": port,
                                    "pid": pid,
                                    "address": local_addr
                                })

        except Exception as e:
            result["error"] = str(e)

        return result

    def analyze_whois(self, ip_address: str) -> Dict:
        """
        Phân tích WHOIS thông tin của IP

        Args:
            ip_address: Địa chỉ IP cần tra

        Returns:
            Dictionary chứa thông tin WHOIS
        """
        whois_path = self.sysinternals_path / "whois64.exe"

        result = {
            "tool": "whois",
            "ip": ip_address,
            "timestamp": datetime.now().isoformat(),
            "info": {},
            "suspicious": False,
            "reasons": []
        }

        if not whois_path.exists():
            result["error"] = "whois64.exe not found"
            return result

        try:
            cmd = [str(whois_path), "-accepteula", ip_address]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if proc.returncode == 0:
                result["raw_output"] = proc.stdout

                # Parse whois output
                for line in proc.stdout.split('\n'):
                    if ':' in line:
                        key, value = line.split(':', 1)
                        result["info"][key.strip()] = value.strip()

                # Phân tích suspicious
                country = result["info"].get("Country", "").lower()
                org = result["info"].get("OrgName", "").lower()

                # Check country (cần customize theo ngữ cảnh)
                suspicious_keywords = [
                    "china telecom", "china unicom",  # Không phải tất cả đều xấu
                    "bulletproof", "offshore",
                    "anonymous", "privacy"
                ]

                for keyword in suspicious_keywords:
                    if keyword in org:
                        result["suspicious"] = True
                        result["reasons"].append(f"Organization contains '{keyword}'")

        except Exception as e:
            result["error"] = str(e)

        return result

    def analyze_dns_cache(self) -> Dict:
        """
        Phân tích DNS cache để tìm domain đáng ngờ

        Returns:
            Dictionary chứa DNS cache và phân tích
        """
        result = {
            "tool": "dns_cache",
            "timestamp": datetime.now().isoformat(),
            "entries": [],
            "suspicious_domains": []
        }

        try:
            cmd = ["ipconfig", "/displaydns"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if proc.returncode == 0:
                output = proc.stdout

                # Parse DNS entries
                current_entry = {}
                for line in output.split('\n'):
                    line = line.strip()

                    if "Record Name" in line:
                        if current_entry:
                            result["entries"].append(current_entry)
                        current_entry = {"name": line.split(':', 1)[1].strip()}

                    elif "Record Type" in line and current_entry:
                        current_entry["type"] = line.split(':', 1)[1].strip()

                    elif "Data" in line and current_entry:
                        current_entry["data"] = line.split(':', 1)[1].strip()

                if current_entry:
                    result["entries"].append(current_entry)

                # Phân tích suspicious domains
                for entry in result["entries"]:
                    domain = entry.get("name", "").lower()

                    if self._is_suspicious_domain(domain):
                        result["suspicious_domains"].append({
                            "domain": domain,
                            "entry": entry,
                            "reason": self._get_domain_suspicion_reason(domain)
                        })

        except Exception as e:
            result["error"] = str(e)

        return result

    def scan_open_shares(self) -> Dict:
        """
        Quét các network shares đang mở

        Returns:
            Dictionary chứa thông tin shares
        """
        result = {
            "tool": "net_share",
            "timestamp": datetime.now().isoformat(),
            "shares": [],
            "suspicious_shares": []
        }

        try:
            cmd = ["net", "share"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if proc.returncode == 0:
                lines = proc.stdout.strip().split('\n')

                for line in lines[3:]:  # Skip headers
                    if line.strip() and not line.startswith('-'):
                        parts = line.split()
                        if len(parts) >= 2:
                            share_name = parts[0]
                            share_path = ' '.join(parts[1:])

                            share_info = {
                                "name": share_name,
                                "path": share_path
                            }

                            result["shares"].append(share_info)

                            # Check suspicious
                            if self._is_suspicious_share(share_name, share_path):
                                result["suspicious_shares"].append({
                                    **share_info,
                                    "reason": "Unusual share name or path"
                                })

        except Exception as e:
            result["error"] = str(e)

        return result

    def analyze_firewall_rules(self) -> Dict:
        """
        Phân tích Windows Firewall rules

        Returns:
            Dictionary chứa firewall rules
        """
        result = {
            "tool": "firewall",
            "timestamp": datetime.now().isoformat(),
            "rules": [],
            "suspicious_rules": [],
            "disabled_firewall": False
        }

        try:
            # Check if firewall is enabled
            cmd = ["netsh", "advfirewall", "show", "allprofiles"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if proc.returncode == 0:
                if "State                                 OFF" in proc.stdout:
                    result["disabled_firewall"] = True
                    result["suspicious_rules"].append({
                        "rule": "Firewall Disabled",
                        "severity": "critical",
                        "reason": "Windows Firewall is turned OFF - system is vulnerable"
                    })

                # Get firewall rules
                cmd2 = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
                proc2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=60)

                if proc2.returncode == 0:
                    # Parse rules (simplified)
                    rules_text = proc2.stdout
                    rule_blocks = rules_text.split('\n\n')

                    for block in rule_blocks[:50]:  # Limit to first 50
                        if "Rule Name:" in block:
                            rule = {}
                            for line in block.split('\n'):
                                if ':' in line:
                                    key, value = line.split(':', 1)
                                    rule[key.strip()] = value.strip()

                            if rule:
                                result["rules"].append(rule)

                                # Check suspicious
                                if self._is_suspicious_firewall_rule(rule):
                                    result["suspicious_rules"].append({
                                        "rule": rule,
                                        "reason": "Allows all inbound or unusual port"
                                    })

        except Exception as e:
            result["error"] = str(e)

        return result

    def _is_suspicious_connection(self, connection: Dict) -> bool:
        """Kiểm tra kết nối có đáng ngờ không"""
        foreign_addr = connection.get("foreign_address", "")

        # Skip localhost
        if "127.0.0.1" in foreign_addr or "0.0.0.0" in foreign_addr:
            return False

        # Check foreign IP
        ip = self._extract_ip(foreign_addr)
        if ip:
            # Check if private IP (might be OK)
            if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
                return False

            # Check if in suspicious list
            if ip in self.suspicious_ips:
                return True

        # Check port
        port = self._extract_port(foreign_addr)
        if port and port in self.suspicious_ports:
            return True

        return False

    def _is_suspicious_domain(self, domain: str) -> bool:
        """Kiểm tra domain có đáng ngờ không"""
        suspicious_tlds = [
            ".tk", ".ml", ".ga", ".cf", ".gq",  # Free TLDs often used by malware
            ".xyz", ".top", ".club",  # Often used by malicious actors
        ]

        suspicious_keywords = [
            "update", "download", "verify", "secure",
            "account", "login", "banking", "paypal",
            "microsoft", "windows", "adobe",
            "dhl", "fedex", "ups",
            "c2", "cnc", "bot", "malware",
            "temp", "tmp", "data"
        ]

        domain_lower = domain.lower()

        # Check TLD
        for tld in suspicious_tlds:
            if domain_lower.endswith(tld):
                return True

        # Check keywords (but be careful with false positives)
        suspicious_count = sum(1 for keyword in suspicious_keywords if keyword in domain_lower)
        if suspicious_count >= 2:
            return True

        # Check for random-looking domains
        if len(domain) > 20 and domain.count('.') < 2:
            # Could be DGA (Domain Generation Algorithm)
            return True

        return False

    def _get_domain_suspicion_reason(self, domain: str) -> str:
        """Lấy lý do domain đáng ngờ"""
        if any(domain.endswith(tld) for tld in [".tk", ".ml", ".ga", ".cf", ".gq"]):
            return "Free TLD often used by malware"

        if len(domain) > 20:
            return "Unusually long domain - possible DGA"

        return "Contains suspicious keywords"

    def _is_suspicious_share(self, name: str, path: str) -> bool:
        """Kiểm tra share có đáng ngờ không"""
        # Default Windows shares are OK
        if name.upper() in ["IPC$", "ADMIN$", "C$", "D$", "PRINT$"]:
            return False

        # Check for unusual paths
        if "temp" in path.lower() or "tmp" in path.lower():
            return True

        return False

    def _is_suspicious_firewall_rule(self, rule: Dict) -> bool:
        """Kiểm tra firewall rule có đáng ngờ không"""
        direction = rule.get("Direction", "")
        action = rule.get("Action", "")

        # Inbound allow all is suspicious
        if direction == "In" and action == "Allow":
            protocol = rule.get("Protocol", "")
            if protocol == "Any":
                return True

        return False

    def _extract_ip(self, address: str) -> Optional[str]:
        """Extract IP từ address string"""
        if ':' in address:
            return address.split(':')[0]
        return address if address else None

    def _extract_port(self, address: str) -> Optional[int]:
        """Extract port từ address string"""
        if ':' in address:
            try:
                return int(address.split(':')[1])
            except:
                pass
        return None

    def full_network_scan(self) -> Dict:
        """
        Quét toàn diện mạng

        Returns:
            Dictionary chứa tất cả kết quả
        """
        print("\n[Network Analyzer] Bắt đầu quét mạng toàn diện...")

        results = {
            "timestamp": datetime.now().isoformat(),
            "scans": {}
        }

        # 1. TCP/UDP connections
        print("[1/5] Quét kết nối TCP/UDP...")
        results["scans"]["tcpview"] = self.run_tcpview()

        # 2. DNS Cache
        print("[2/5] Phân tích DNS cache...")
        results["scans"]["dns_cache"] = self.analyze_dns_cache()

        # 3. Network shares
        print("[3/5] Quét network shares...")
        results["scans"]["shares"] = self.scan_open_shares()

        # 4. Firewall rules
        print("[4/5] Phân tích firewall rules...")
        results["scans"]["firewall"] = self.analyze_firewall_rules()

        # 5. WHOIS for suspicious IPs
        print("[5/5] Tra WHOIS các IP đáng ngờ...")
        tcpview_result = results["scans"]["tcpview"]
        whois_results = []

        checked_ips = set()
        for conn in tcpview_result.get("suspicious_connections", [])[:5]:  # Limit to 5
            ip = self._extract_ip(conn.get("foreign_address", ""))
            if ip and ip not in checked_ips and not ip.startswith("127."):
                checked_ips.add(ip)
                whois_results.append(self.analyze_whois(ip))

        results["scans"]["whois"] = whois_results

        print("[Network Analyzer] Hoàn thành quét mạng!")

        return results


if __name__ == "__main__":
    # Test
    analyzer = NetworkAnalyzer()

    print("=== NETWORK ANALYZER TEST ===")
    results = analyzer.full_network_scan()

    print("\n=== SUMMARY ===")
    print(f"Suspicious connections: {len(results['scans']['tcpview'].get('suspicious_connections', []))}")
    print(f"Suspicious domains: {len(results['scans']['dns_cache'].get('suspicious_domains', []))}")
    print(f"Suspicious shares: {len(results['scans']['shares'].get('suspicious_shares', []))}")
    print(f"Suspicious firewall rules: {len(results['scans']['firewall'].get('suspicious_rules', []))}")
