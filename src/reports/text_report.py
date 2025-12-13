"""Text Report Generator"""

from datetime import datetime
from pathlib import Path
from typing import Dict


class TextReportGenerator:
    """Generate text security reports"""
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
    
    def generate(self, results: Dict, output_file: str = None) -> str:
        """Generate text report"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = self.output_dir / f"security_report_{timestamp}.txt"
        
        analysis = results.get("analysis", {})
        risk = analysis.get("overall_risk", "unknown").upper()
        counts = analysis.get("threat_count", {})
        threats = analysis.get("threats", [])
        
        content = f"""
{'='*80}
                    SECURITY SCAN REPORT
{'='*80}

Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
Risk Level: {risk}

{'='*80}
STATISTICS
{'='*80}

Critical: {counts.get('critical', 0)}
High:     {counts.get('high', 0)}
Medium:   {counts.get('medium', 0)}
Low:      {counts.get('low', 0)}

{'='*80}
DETECTED THREATS
{'='*80}
"""
        
        if threats:
            for i, threat in enumerate(threats, 1):
                content += f"""
[{i}] {threat.get('title', 'Unknown')}
{'-'*60}
Severity: {threat.get('severity', 'unknown').upper()}
Type: {threat.get('type', 'unknown')}
Module: {threat.get('module', 'unknown')}
"""
        else:
            content += "\nNo significant threats detected.\n"
        
        content += f"""
{'='*80}
RECOMMENDATIONS
{'='*80}
"""
        for rec in analysis.get("recommendations", []):
            content += f"• {rec}\n"
        
        content += f"""
{'='*80}
                         END OF REPORT
{'='*80}
"""
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(content)
        
        return str(output_file)
