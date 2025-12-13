"""HTML Report Generator"""

from datetime import datetime
from pathlib import Path
from typing import Dict
from ..ui.styles import get_risk_color


class HTMLReportGenerator:
    """Generate HTML security reports"""
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
    
    def generate(self, results: Dict, output_file: str = None) -> str:
        """Generate HTML report"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = self.output_dir / f"security_report_{timestamp}.html"
        
        analysis = results.get("analysis", {})
        risk = analysis.get("overall_risk", "unknown")
        risk_color = get_risk_color(risk)
        counts = analysis.get("threat_count", {})
        threats = analysis.get("threats", [])
        
        html = self._generate_html(risk, risk_color, counts, threats, analysis, results)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        return str(output_file)
    
    def _generate_html(self, risk, risk_color, counts, threats, analysis, results) -> str:
        """Generate HTML content"""
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', sans-serif; background: #f5f5f5; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 40px; text-align: center; }}
        .header h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        .risk-overview {{ background: {risk_color}; color: white; padding: 30px; text-align: center; }}
        .risk-level {{ font-size: 3em; font-weight: bold; text-transform: uppercase; }}
        .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; padding: 30px; background: #f8f9fa; }}
        .stat-card {{ background: white; padding: 20px; border-radius: 8px; text-align: center; }}
        .stat-card .number {{ font-size: 2.5em; font-weight: bold; }}
        .stat-card.critical .number {{ color: #dc3545; }}
        .stat-card.high .number {{ color: #fd7e14; }}
        .stat-card.medium .number {{ color: #ffc107; }}
        .stat-card.low .number {{ color: #28a745; }}
        .section {{ padding: 30px; }}
        .section h2 {{ color: #333; margin-bottom: 20px; border-bottom: 3px solid #667eea; padding-bottom: 10px; }}
        .threat-item {{ background: #f8f9fa; padding: 20px; margin-bottom: 15px; border-radius: 8px; border-left: 5px solid #dc3545; }}
        .threat-item.high {{ border-left-color: #fd7e14; }}
        .threat-item.medium {{ border-left-color: #ffc107; }}
        .severity {{ display: inline-block; padding: 5px 15px; border-radius: 20px; color: white; font-size: 0.85em; font-weight: bold; text-transform: uppercase; }}
        .severity.critical {{ background: #dc3545; }}
        .severity.high {{ background: #fd7e14; }}
        .severity.medium {{ background: #ffc107; color: #333; }}
        .recommendations {{ background: #d4edda; padding: 20px; border-radius: 8px; border-left: 5px solid #28a745; }}
        .recommendations li {{ padding: 10px; margin: 5px 0; background: white; border-radius: 5px; list-style: none; }}
        .recommendations li:before {{ content: "✓ "; color: #28a745; font-weight: bold; }}
        .footer {{ background: #333; color: white; text-align: center; padding: 20px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ SECURITY SCAN REPORT</h1>
            <div>{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
        </div>
        <div class="risk-overview">
            <h2>Overall Risk Level</h2>
            <div class="risk-level">{risk.upper()}</div>
        </div>
        <div class="stats">
            <div class="stat-card critical"><div class="label">Critical</div><div class="number">{counts.get('critical', 0)}</div></div>
            <div class="stat-card high"><div class="label">High</div><div class="number">{counts.get('high', 0)}</div></div>
            <div class="stat-card medium"><div class="label">Medium</div><div class="number">{counts.get('medium', 0)}</div></div>
            <div class="stat-card low"><div class="label">Low</div><div class="number">{counts.get('low', 0)}</div></div>
        </div>
        <div class="section">
            <h2>⚠️ Detected Threats</h2>
            {self._generate_threats_html(threats)}
        </div>
        <div class="section">
            <div class="recommendations">
                <h3>💡 Recommendations</h3>
                <ul>
                    {''.join(f'<li>{r}</li>' for r in analysis.get('recommendations', []))}
                </ul>
            </div>
        </div>
        <div class="footer">
            <p>Sysinternals Security Scanner v3.0</p>
        </div>
    </div>
</body>
</html>"""
    
    def _generate_threats_html(self, threats: list) -> str:
        """Generate threats HTML"""
        if not threats:
            return '<div class="threat-item" style="border-left-color: #28a745;"><h3>✅ No significant threats detected</h3></div>'
        
        html = ""
        for t in threats[:20]:  # Limit
            severity = t.get("severity", "medium")
            html += f"""
            <div class="threat-item {severity}">
                <span class="severity {severity}">{severity}</span>
                <h3>{t.get('title', 'Unknown')}</h3>
                <p>Type: {t.get('type', 'unknown')} | Module: {t.get('module', 'unknown')}</p>
            </div>"""
        return html
