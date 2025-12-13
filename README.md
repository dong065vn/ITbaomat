# 🛡️ Trình Quét Bảo Mật Sysinternals v3.0
# 🛡️ Sysinternals Security Scanner v3.0

Trình quét bảo mật Windows nâng cao sử dụng Microsoft Sysinternals Suite.
Advanced Windows security scanner using Microsoft Sysinternals Suite.

## Tính năng / Features

- **Phân tích mạng / Network Analysis**: Phát hiện kết nối C&C, cổng đáng ngờ, DNS tunneling
- **Phân tích tiến trình / Process Analysis**: Tìm process injection, cryptominer, tiến trình đáng ngờ
- **Phân tích Registry**: Phát hiện cơ chế persistence, IFEO hijacking, dịch vụ độc hại
- **Phân tích ổ đĩa / Disk Analysis**: Phát hiện ransomware, quét ADS, vị trí file đáng ngờ
- **Quét virus / Virus Scanner**: Phát hiện malware dựa trên signature và heuristic với cách ly

## Yêu cầu / Requirements

- Windows 10/11
- Python 3.8+
- [Sysinternals Suite](https://docs.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite)

## Cài đặt / Installation

1. Clone hoặc tải repository này
2. Tải Sysinternals Suite và giải nén vào thư mục `SysinternalsSuite/`
3. Chạy ứng dụng:

```bash
python run.py
```

Hoặc chạy với quyền Admin (khuyến nghị):
```bash
run_admin.bat
```

## Sử dụng / Usage

### Chế độ GUI / GUI Mode
```bash
python run.py
```

### Các chế độ quét / Scan Modes
- **Quét nhanh / Quick Scan**: Mạng + Tiến trình (2-5 phút)
- **Quét đầy đủ / Full Scan**: Tất cả module trừ virus scanner (10-30 phút)
- **Quét sâu / Deep Scan**: Quét pháp y đầy đủ bao gồm virus scanner (30-60 phút)

## Cấu trúc dự án / Project Structure

```
├── run.py              # Khởi chạy ứng dụng / Application launcher
├── run_admin.bat       # Chạy với quyền Admin / Run as Administrator
├── src/
│   ├── analyzers/      # Các bộ phân tích bảo mật / Security analyzers
│   ├── core/           # Scanner orchestrator, threat engine
│   ├── ui/             # Giao diện Tkinter / Tkinter GUI
│   ├── data/           # Cơ sở dữ liệu mối đe dọa / Threat database
│   ├── reports/        # Trình tạo báo cáo / Report generators
│   └── utils/          # Tiện ích / Utilities (bao gồm lang.py cho tiếng Việt)
├── config/             # File cấu hình / Configuration files
├── SysinternalsSuite/  # Công cụ Sysinternals / Sysinternals tools
├── reports/            # Báo cáo đã tạo / Generated reports
└── quarantine/         # File đã cách ly / Quarantined files
```

## Quyền Administrator / Administrator Rights

Để có đầy đủ chức năng, chạy với quyền Administrator. Không có quyền admin:
- Phân tích mạng: Giới hạn
- Dump bộ nhớ tiến trình: Tắt
- Quét Registry sâu: Giới hạn
- Phân tích dịch vụ: Giới hạn

For full functionality, run as Administrator. Without admin rights:
- Network analysis: Limited
- Process memory dump: Disabled
- Registry deep scan: Limited
- Service analysis: Limited

## Ngôn ngữ / Language

Ứng dụng hỗ trợ tiếng Việt cho toàn bộ giao diện và log.
The application supports Vietnamese for the entire interface and logs.

File ngôn ngữ: `src/utils/lang.py`

## Giấy phép / License

Công cụ này sử dụng Microsoft Sysinternals Suite. Xem [Sysinternals EULA](https://docs.microsoft.com/en-us/sysinternals/license-terms).
