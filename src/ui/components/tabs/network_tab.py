"""Network Tab - Tab mạng"""
from .base_tab import BaseTab
from ....utils.lang import RESULTS


class NetworkTab(BaseTab):
    TAB_NAME = "Mạng"
    TAB_ICON = "🌐"
    
    def update_results(self, results: dict):
        """Update with network scan results / Cập nhật kết quả quét mạng"""
        self.clear()
        
        network = results.get("module_results", {}).get("network", {})
        scans = network.get("scans", {})
        
        # Connections
        conn = scans.get("connections", {})
        self.append(RESULTS["tcp_udp_connections"] + "\n")
        self.append(RESULTS["total_connections"].format(count=len(conn.get('findings', []))) + "\n")
        self.append(RESULTS["suspicious_count"].format(count=len(conn.get('suspicious', []))) + "\n")
        
        suspicious_ports = conn.get("suspicious_ports", [])
        self.append(RESULTS["suspicious_ports"].format(count=len(suspicious_ports)) + "\n\n")
        
        if conn.get("suspicious"):
            self.append(RESULTS["suspicious_connections"] + "\n")
            for c in conn.get("suspicious", [])[:10]:
                self.append(f"  {c.get('foreign_address')} (PID: {c.get('pid')})\n")
            self.append("\n")
        
        if suspicious_ports:
            self.append(RESULTS["suspicious_ports_list"] + "\n")
            for p in suspicious_ports:
                self.append(f"  Cổng {p.get('port')}: {p.get('description')}\n")
            self.append("\n")
        
        # DNS
        dns = scans.get("dns_cache", {})
        self.append(RESULTS["dns_cache"] + "\n")
        self.append(RESULTS["dns_entries"].format(count=len(dns.get('findings', []))) + "\n")
        self.append(RESULTS["suspicious_domains"].format(count=len(dns.get('suspicious', []))) + "\n\n")
        
        if dns.get("suspicious"):
            self.append(RESULTS["suspicious_domains_list"] + "\n")
            for d in dns.get("suspicious", [])[:10]:
                self.append(f"  {d.get('name')}\n")
            self.append("\n")
        
        # Firewall
        fw = scans.get("firewall", {})
        status = RESULTS["firewall_enabled"] if fw.get("firewall_enabled", True) else RESULTS["firewall_disabled"]
        self.append(RESULTS["firewall_status"].format(status=status) + "\n")
        
        if fw.get("suspicious"):
            self.append(RESULTS["suspicious_rules"] + "\n")
