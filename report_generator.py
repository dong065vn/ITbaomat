"""
Module tạo báo cáo chi tiết về kết quả quét bảo mật
Hỗ trợ nhiều định dạng: HTML, PDF, JSON, TXT
"""

import json
from datetime import datetime
from typing import Dict, List
import os
from pathlib import Path


class ReportGenerator:
    def __init__(self):
        """Khởi tạo Report Generator"""
        self.report_data = {}
        self.output_dir = Path("reports")
        self.output_dir.mkdir(exist_ok=True)

    def generate_html_report(self, scan_results: Dict, analysis: Dict,
                            output_file: str = None) -> str:
        """
        Tạo báo cáo HTML chi tiết

        Args:
            scan_results: Kết quả quét từ SecurityScanner
            analysis: Phân tích từ ThreatAnalyzer
            output_file: Tên file output (None = auto generate)

        Returns:
            Đường dẫn đến file HTML
        """
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = self.output_dir / f"security_report_{timestamp}.html"

        # Tạo HTML content
        html_content = self._generate_html_content(scan_results, analysis)

        # Ghi file
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)

        print(f"[SUCCESS] Đã tạo báo cáo HTML: {output_file}")
        return str(output_file)

    def _generate_html_content(self, scan_results: Dict, analysis: Dict) -> str:
        """Tạo nội dung HTML cho báo cáo"""

        overall_risk = analysis.get("overall_risk", "unknown")
        risk_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745",
            "unknown": "#6c757d"
        }
        risk_color = risk_colors.get(overall_risk, "#6c757d")

        threat_count = analysis.get("threat_count", {})
        threats = analysis.get("threats", [])
        recommendations = analysis.get("recommendations", [])

        html = f"""<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Báo Cáo Bảo Mật Hệ Thống</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #f5f5f5;
            padding: 20px;
            line-height: 1.6;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }}

        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            text-align: center;
        }}

        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}

        .header .timestamp {{
            opacity: 0.9;
            font-size: 0.9em;
        }}

        .risk-overview {{
            background: {risk_color};
            color: white;
            padding: 30px;
            text-align: center;
        }}

        .risk-overview h2 {{
            font-size: 2em;
            margin-bottom: 10px;
            text-transform: uppercase;
        }}

        .risk-overview .risk-level {{
            font-size: 3em;
            font-weight: bold;
            margin: 20px 0;
            text-transform: uppercase;
        }}

        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            padding: 30px;
            background: #f8f9fa;
        }}

        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }}

        .stat-card .number {{
            font-size: 2.5em;
            font-weight: bold;
            margin: 10px 0;
        }}

        .stat-card.critical .number {{ color: #dc3545; }}
        .stat-card.high .number {{ color: #fd7e14; }}
        .stat-card.medium .number {{ color: #ffc107; }}
        .stat-card.low .number {{ color: #28a745; }}

        .stat-card .label {{
            color: #6c757d;
            text-transform: uppercase;
            font-size: 0.9em;
            letter-spacing: 1px;
        }}

        .section {{
            padding: 30px;
        }}

        .section h2 {{
            color: #333;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 3px solid #667eea;
        }}

        .threat-item {{
            background: #f8f9fa;
            padding: 20px;
            margin-bottom: 15px;
            border-radius: 8px;
            border-left: 5px solid #dc3545;
        }}

        .threat-item.medium {{
            border-left-color: #ffc107;
        }}

        .threat-item.low {{
            border-left-color: #28a745;
        }}

        .threat-item h3 {{
            color: #333;
            margin-bottom: 10px;
        }}

        .threat-item .severity {{
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            font-size: 0.85em;
            font-weight: bold;
            margin-bottom: 10px;
            text-transform: uppercase;
        }}

        .severity.critical {{ background: #dc3545; }}
        .severity.high {{ background: #fd7e14; }}
        .severity.medium {{ background: #ffc107; color: #333; }}
        .severity.low {{ background: #28a745; }}

        .threat-details {{
            background: white;
            padding: 15px;
            margin-top: 10px;
            border-radius: 5px;
            font-size: 0.9em;
        }}

        .remediation {{
            background: #e7f3ff;
            padding: 15px;
            margin-top: 15px;
            border-radius: 5px;
            border-left: 4px solid #0066cc;
        }}

        .remediation h4 {{
            color: #0066cc;
            margin-bottom: 10px;
        }}

        .remediation-step {{
            background: white;
            padding: 15px;
            margin: 10px 0;
            border-radius: 5px;
            border-left: 3px solid #0066cc;
        }}

        .remediation-step .step-number {{
            display: inline-block;
            width: 30px;
            height: 30px;
            background: #0066cc;
            color: white;
            border-radius: 50%;
            text-align: center;
            line-height: 30px;
            font-weight: bold;
            margin-right: 10px;
        }}

        .remediation-step h5 {{
            display: inline;
            color: #333;
        }}

        .remediation-step ul {{
            margin: 10px 0 10px 40px;
            list-style: disc;
        }}

        .remediation-step .warning {{
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 10px;
            margin-top: 10px;
            border-radius: 3px;
        }}

        .remediation-step .warning:before {{
            content: "⚠️ ";
            font-weight: bold;
        }}

        .recommendations {{
            background: #d4edda;
            padding: 20px;
            border-radius: 8px;
            border-left: 5px solid #28a745;
        }}

        .recommendations h3 {{
            color: #155724;
            margin-bottom: 15px;
        }}

        .recommendations ul {{
            list-style: none;
        }}

        .recommendations li {{
            padding: 10px;
            margin: 5px 0;
            background: white;
            border-radius: 5px;
        }}

        .recommendations li:before {{
            content: "✓ ";
            color: #28a745;
            font-weight: bold;
            margin-right: 10px;
        }}

        .footer {{
            background: #333;
            color: white;
            text-align: center;
            padding: 20px;
        }}

        .footer a {{
            color: #667eea;
            text-decoration: none;
        }}

        @media print {{
            body {{
                background: white;
            }}
            .container {{
                box-shadow: none;
            }}
        }}

        .note-box {{
            background: #fff3cd;
            border: 2px solid #ffc107;
            border-radius: 8px;
            padding: 20px;
            margin: 20px 0;
        }}

        .note-box h3 {{
            color: #856404;
            margin-bottom: 10px;
        }}

        .note-box ul {{
            margin-left: 20px;
        }}

        .note-box li {{
            margin: 8px 0;
            color: #856404;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ BÁO CÁO BẢO MẬT HỆ THỐNG</h1>
            <div class="timestamp">Thời gian tạo: {datetime.now().strftime("%d/%m/%Y %H:%M:%S")}</div>
        </div>

        <div class="risk-overview">
            <h2>Đánh Giá Rủi Ro Tổng Thể</h2>
            <div class="risk-level">{overall_risk.upper()}</div>
            <p>Hệ thống của bạn đang ở mức rủi ro <strong>{overall_risk.upper()}</strong></p>
        </div>

        <div class="stats">
            <div class="stat-card critical">
                <div class="label">Critical</div>
                <div class="number">{threat_count.get('critical', 0)}</div>
            </div>
            <div class="stat-card high">
                <div class="label">High</div>
                <div class="number">{threat_count.get('high', 0)}</div>
            </div>
            <div class="stat-card medium">
                <div class="label">Medium</div>
                <div class="number">{threat_count.get('medium', 0)}</div>
            </div>
            <div class="stat-card low">
                <div class="label">Low</div>
                <div class="number">{threat_count.get('low', 0)}</div>
            </div>
        </div>

        <div class="section">
            <h2>⚠️ Mối Đe Dọa Phát Hiện</h2>

            <div class="note-box">
                <h3>📌 LƯU Ý QUAN TRỌNG</h3>
                <ul>
                    <li><strong>KHÔNG HOẢNG LOẠN:</strong> Một số findings có thể là false positive hoặc cần xác minh thêm</li>
                    <li><strong>BACKUP DỮ LIỆU:</strong> Trước khi thực hiện bất kỳ thay đổi nào, hãy backup dữ liệu quan trọng</li>
                    <li><strong>XÁC MINH KỸ:</strong> Google tên file/process để xác định có phải malware thật không</li>
                    <li><strong>THAM KHẢO CHUYÊN GIA:</strong> Nếu không chắc chắn, hãy liên hệ chuyên gia IT/bảo mật</li>
                    <li><strong>GHI CHÉP:</strong> Lưu lại tất cả thông tin findings để tiện điều tra sau này</li>
                </ul>
            </div>
"""

        # Thêm các threats
        if threats:
            for threat in threats:
                severity = threat.get("severity", "medium")
                title = threat.get("title", "Unknown Threat")
                threat_info = threat.get("threat_info", {})
                description = threat_info.get("description", "Không có mô tả")
                risks = threat_info.get("risks", [])
                remediation_steps = threat_info.get("remediation", [])
                prevention = threat_info.get("prevention", [])

                html += f"""
            <div class="threat-item {severity}">
                <span class="severity {severity}">{severity}</span>
                <h3>{title}</h3>
                <p>{description}</p>

                <div class="threat-details">
                    <h4>Rủi ro:</h4>
                    <ul>
"""
                for risk in risks:
                    html += f"                        <li>{risk}</li>\n"

                html += """
                    </ul>
                </div>
"""

                # Thêm remediation steps
                if remediation_steps:
                    html += """
                <div class="remediation">
                    <h4>🔧 Hướng Dẫn Xử Lý Chi Tiết:</h4>
"""
                    for step in remediation_steps:
                        step_num = step.get("step", 0)
                        action = step.get("action", "")
                        details = step.get("details", [])
                        warning = step.get("warning", "")

                        html += f"""
                    <div class="remediation-step">
                        <span class="step-number">{step_num}</span>
                        <h5>{action}</h5>
                        <ul>
"""
                        for detail in details:
                            html += f"                            <li>{detail}</li>\n"

                        html += "                        </ul>\n"

                        if warning:
                            html += f"""
                        <div class="warning">
                            <strong>CẢNH BÁO:</strong> {warning}
                        </div>
"""
                        html += "                    </div>\n"

                    html += "                </div>\n"

                # Thêm prevention
                if prevention:
                    html += """
                <div class="threat-details">
                    <h4>Phòng Ngừa Trong Tương Lai:</h4>
                    <ul>
"""
                    for prev in prevention:
                        html += f"                        <li>{prev}</li>\n"

                    html += """
                    </ul>
                </div>
"""

                html += "            </div>\n"
        else:
            html += """
            <div class="threat-item low">
                <h3>✅ Không phát hiện mối đe dọa nghiêm trọng</h3>
                <p>Hệ thống của bạn có vẻ an toàn. Tuy nhiên, vẫn nên thực hiện các biện pháp phòng ngừa.</p>
            </div>
"""

        html += """
        </div>

        <div class="section">
            <div class="recommendations">
                <h3>💡 Khuyến Nghị Bảo Mật</h3>
                <ul>
"""
        for rec in recommendations:
            html += f"                    <li>{rec}</li>\n"

        html += f"""
                </ul>
            </div>
        </div>

        <div class="section">
            <h2>📊 Chi Tiết Kỹ Thuật</h2>
            <div class="threat-details">
                <h4>Công cụ đã sử dụng:</h4>
                <ul>
"""

        for tool_name in scan_results.keys():
            html += f"                    <li><strong>{tool_name}</strong></li>\n"

        html += f"""
                </ul>

                <h4 style="margin-top: 20px;">Thời gian quét:</h4>
                <p>{analysis.get('timestamp', 'Unknown')}</p>
            </div>
        </div>

        <div class="footer">
            <p><strong>Sysinternals Security Scanner</strong></p>
            <p>Powered by <a href="https://docs.microsoft.com/en-us/sysinternals/" target="_blank">Sysinternals Suite</a></p>
            <p style="margin-top: 10px; font-size: 0.9em;">
                ⚠️ Báo cáo này chỉ mang tính chất tham khảo. Vui lòng xác minh kỹ trước khi thực hiện bất kỳ thay đổi nào.
            </p>
        </div>
    </div>
</body>
</html>
"""

        return html

    def generate_text_report(self, scan_results: Dict, analysis: Dict,
                           output_file: str = None) -> str:
        """
        Tạo báo cáo text đơn giản

        Args:
            scan_results: Kết quả quét
            analysis: Phân tích
            output_file: Tên file output

        Returns:
            Đường dẫn đến file
        """
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = self.output_dir / f"security_report_{timestamp}.txt"

        overall_risk = analysis.get("overall_risk", "unknown")
        threat_count = analysis.get("threat_count", {})
        threats = analysis.get("threats", [])
        recommendations = analysis.get("recommendations", [])

        content = f"""
{'='*80}
                    BÁO CÁO BẢO MẬT HỆ THỐNG
{'='*80}

Thời gian: {datetime.now().strftime("%d/%m/%Y %H:%M:%S")}
Mức độ rủi ro: {overall_risk.upper()}

{'='*80}
THỐNG KÊ
{'='*80}

Critical: {threat_count.get('critical', 0)}
High:     {threat_count.get('high', 0)}
Medium:   {threat_count.get('medium', 0)}
Low:      {threat_count.get('low', 0)}

{'='*80}
MỐI ĐE DỌA PHÁT HIỆN
{'='*80}

"""

        if threats:
            for i, threat in enumerate(threats, 1):
                severity = threat.get("severity", "medium").upper()
                title = threat.get("title", "Unknown")
                threat_info = threat.get("threat_info", {})

                content += f"""
[{i}] {title}
{'-'*80}
Mức độ: {severity}
Mô tả: {threat_info.get('description', 'N/A')}

Rủi ro:
"""
                for risk in threat_info.get("risks", []):
                    content += f"  - {risk}\n"

                content += "\nHướng dẫn xử lý:\n"
                for step in threat_info.get("remediation", []):
                    content += f"\nBƯỚC {step.get('step')}: {step.get('action')}\n"
                    for detail in step.get("details", []):
                        content += f"  • {detail}\n"
                    if step.get("warning"):
                        content += f"  ⚠️ CẢNH BÁO: {step.get('warning')}\n"

                content += "\n" + "="*80 + "\n"
        else:
            content += "\n✅ Không phát hiện mối đe dọa nghiêm trọng\n\n"

        content += f"""
{'='*80}
KHUYẾN NGHỊ
{'='*80}

"""
        for i, rec in enumerate(recommendations, 1):
            content += f"{i}. {rec}\n"

        content += f"""
{'='*80}
CHI TIẾT KỸ THUẬT
{'='*80}

Công cụ đã sử dụng:
"""
        for tool_name in scan_results.keys():
            content += f"  - {tool_name}\n"

        content += f"""
Thời gian quét: {analysis.get('timestamp', 'Unknown')}

{'='*80}
                            KẾT THÚC BÁO CÁO
{'='*80}
"""

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(content)

        print(f"[SUCCESS] Đã tạo báo cáo text: {output_file}")
        return str(output_file)

    def generate_json_report(self, scan_results: Dict, analysis: Dict,
                           output_file: str = None) -> str:
        """
        Tạo báo cáo JSON

        Args:
            scan_results: Kết quả quét
            analysis: Phân tích
            output_file: Tên file output

        Returns:
            Đường dẫn đến file
        """
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = self.output_dir / f"security_report_{timestamp}.json"

        report = {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "report_version": "1.0",
                "scanner": "Sysinternals Security Scanner"
            },
            "scan_results": scan_results,
            "analysis": analysis
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        print(f"[SUCCESS] Đã tạo báo cáo JSON: {output_file}")
        return str(output_file)


if __name__ == "__main__":
    # Test
    generator = ReportGenerator()

    # Test data
    test_scan = {
        "autoruns": {
            "success": True,
            "findings": []
        }
    }

    test_analysis = {
        "timestamp": datetime.now().isoformat(),
        "overall_risk": "low",
        "threat_count": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        },
        "threats": [],
        "recommendations": [
            "Cập nhật hệ thống thường xuyên",
            "Sử dụng antivirus"
        ]
    }

    # generator.generate_html_report(test_scan, test_analysis)
    # generator.generate_text_report(test_scan, test_analysis)
