# 🛡️ Sysinternals Security Scanner

Công cụ quét bảo mật chuyên sâu cho Windows sử dụng Sysinternals Suite - Phát hiện malware, rootkit, và các mối đe dọa bảo mật.

## ✨ Tính Năng

### 🔍 Quét Toàn Diện
- **Autoruns**: Phát hiện phần mềm tự khởi động độc hại
- **Sigcheck**: Kiểm tra chữ ký số và phát hiện file không tin cậy
- **ListDLLs**: Phát hiện DLL injection, DLL hijacking
- **Streams**: Tìm Alternate Data Streams (ADS) ẩn malware
- **Handle**: Kiểm tra file handles đáng ngờ
- **Và nhiều công cụ khác...**

### 🎯 Các Mối Đe Dọa Phát Hiện Được
1. **Malware & Trojans**
   - Phần mềm độc hại tự khởi động
   - File không có chữ ký số
   - Process injection attacks

2. **Rootkits & Advanced Threats**
   - Driver độc hại
   - Kernel-mode rootkits
   - Hidden processes

3. **Data Hiding**
   - Alternate Data Streams (ADS)
   - Steganography
   - Hidden malware trong file bình thường

4. **Network Threats**
   - Kết nối C&C server
   - Backdoors
   - Data exfiltration

5. **Privilege Escalation**
   - Weak file permissions
   - Service vulnerabilities
   - Registry exploitation

### 📊 Báo Cáo Chi Tiết
- **HTML Report**: Báo cáo đẹp mắt, chi tiết với màu sắc phân loại
- **Text Report**: Báo cáo dạng văn bản đơn giản
- **JSON Report**: Dữ liệu thô để phân tích thêm

### 🔧 Hướng Dẫn Xử Lý
Mỗi mối đe dọa đều có:
- **Mô tả chi tiết**: Giải thích mối nguy hiểm
- **Đánh giá rủi ro**: Các hậu quả có thể xảy ra
- **Hướng dẫn từng bước**: Cách xử lý an toàn
- **Cảnh báo**: Những điều cần lưu ý
- **Phòng ngừa**: Cách tránh trong tương lai

## 📋 Yêu Cầu Hệ Thống

- **OS**: Windows 7/8/10/11 (64-bit)
- **Python**: 3.7 trở lên
- **Quyền**: Administrator (khuyến nghị)
- **Sysinternals Suite**: Đã bao gồm trong dự án

## 🚀 Cài Đặt & Sử Dụng

### Cách 1: Chạy GUI (Khuyến nghị)

```bash
# Chạy ứng dụng GUI
python main_gui.py
```

**Lưu ý**: Nên chạy với quyền Administrator để có kết quả chính xác nhất.

### Cách 2: Sử dụng Command Line

```python
from security_scanner import SecurityScanner
from threat_analyzer import ThreatAnalyzer
from report_generator import ReportGenerator

# Khởi tạo
scanner = SecurityScanner()
analyzer = ThreatAnalyzer()
reporter = ReportGenerator()

# Quét nhanh
results = scanner.quick_scan()

# Phân tích
analysis = analyzer.analyze_findings(results)

# Tạo báo cáo HTML
reporter.generate_html_report(results, analysis)
```

## 📖 Hướng Dẫn Chi Tiết

### 1️⃣ Quét Nhanh (Quick Scan)
Quét các vị trí quan trọng nhất:
- Chương trình tự khởi động
- File System32
- DLL đang load
- ADS trong thư mục người dùng

**Thời gian**: 2-5 phút

### 2️⃣ Quét Toàn Diện (Full Scan)
Quét sâu toàn bộ hệ thống:
- Tất cả features của Quick Scan
- File handles
- Registry permissions
- Network connections
- Process tree

**Thời gian**: 10-30 phút

### 3️⃣ Quét Tùy Chỉnh (Custom Scan)
Chọn công cụ cụ thể và đường dẫn cần quét.

## ⚠️ Lưu Ý Quan Trọng

### ❗ TRƯỚC KHI BẮT ĐẦU
1. **BACKUP DỮ LIỆU**: Luôn backup trước khi thực hiện bất kỳ thay đổi nào
2. **XÁC MINH**: Không phải tất cả findings đều là malware - cần xác minh kỹ
3. **QUYỀN ADMIN**: Chạy với quyền Administrator để có kết quả chính xác
4. **ĐÓNG ỨNG DỤNG**: Đóng các ứng dụng không cần thiết trước khi quét

### 🔍 KHI PHÁT HIỆN MỐI ĐE DỌA

#### Critical/High Severity:
1. **NGẮT MẠNG NGAY**: Nếu phát hiện kết nối C&C
2. **KHÔNG XÓA NGAY**: Backup file đáng ngờ để phân tích
3. **GHI CHÉP**: Lưu lại mọi thông tin (tên file, đường dẫn, MD5/SHA256)
4. **XÁC MINH**:
   - Google tên file/process
   - Kiểm tra trên VirusTotal.com
   - Tra MD5/SHA256 hash
5. **THAM KHẢO CHUYÊN GIA**: Nếu không chắc, liên hệ IT/security team

#### Medium/Low Severity:
1. **ĐÁNH GIÁ**: Xem có phải false positive không
2. **TÌM HIỂU**: Research trước khi hành động
3. **THEO DÕI**: Giám sát trong vài ngày

### ⚡ FALSE POSITIVES THƯỜNG GẶP

Một số findings có thể KHÔNG phải malware:

1. **File không có chữ ký số**:
   - Phần mềm open-source
   - Tools tự viết
   - Game mods/trainers (vẫn có thể nguy hiểm)

2. **DLL trong temp folder**:
   - Installers đang chạy
   - Updates đang cài
   - Build tools (Visual Studio, etc.)

3. **Alternate Data Streams**:
   - Zone.Identifier: Bình thường (đánh dấu file download)
   - Thumbnail cache: Bình thường

4. **Quyền truy cập rộng**:
   - Một số phần mềm cần quyền đặc biệt
   - Shared folders có thể cần Everyone access

### 🛡️ SAU KHI XỬ LÝ

1. **ĐỔI MẬT KHẨU**: Tất cả tài khoản quan trọng
2. **ENABLE 2FA**: Cho email, banking, social media
3. **GIÁM SÁT**:
   - Kiểm tra giao dịch ngân hàng
   - Theo dõi hoạt động tài khoản
   - Chạy lại scan sau 1 tuần
4. **CẬP NHẬT**:
   - Windows Update
   - Antivirus definitions
   - Tất cả phần mềm

## 🗂️ Cấu Trúc Dự Án

```
ITbaomat/
├── SysinternalsSuite/          # Các công cụ Sysinternals
├── main_gui.py                 # Giao diện GUI chính
├── security_scanner.py         # Module quét bảo mật
├── threat_analyzer.py          # Module phân tích mối đe dọa
├── report_generator.py         # Module tạo báo cáo
├── sysinternals_config.json    # Cấu hình các công cụ
├── requirements.txt            # Dependencies (không có - chỉ dùng stdlib)
├── README.md                   # File này
└── reports/                    # Thư mục chứa báo cáo (tự tạo)
```

## 📚 Tài Liệu Tham Khảo

### Sysinternals Suite
- [Sysinternals Official](https://docs.microsoft.com/en-us/sysinternals/)
- [Autoruns Documentation](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)
- [Process Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/process-explorer)

### Threat Intelligence
- [VirusTotal](https://www.virustotal.com/) - Quét file/URL
- [AbuseIPDB](https://www.abuseipdb.com/) - Kiểm tra IP độc hại
- [URLhaus](https://urlhaus.abuse.ch/) - Database malware URLs
- [MITRE ATT&CK](https://attack.mitre.org/) - Tactics & Techniques

### Malware Analysis
- [Malwarebytes Blog](https://blog.malwarebytes.com/)
- [Bleeping Computer](https://www.bleepingcomputer.com/)
- [Hybrid Analysis](https://www.hybrid-analysis.com/)

## 🤝 Đóng Góp

Nếu bạn phát hiện bug hoặc có ý tưởng cải thiện, vui lòng:
1. Mở issue
2. Fork và tạo pull request
3. Liên hệ trực tiếp

## ⚖️ Disclaimer

- **TRÁCH NHIỆM**: Người dùng chịu trách nhiệm cho mọi hành động thực hiện dựa trên kết quả quét
- **BẢO HÀNH**: Công cụ này KHÔNG có bảo hành, cung cấp "AS-IS"
- **MỤC ĐÍCH**: Chỉ dùng cho mục đích bảo mật hợp pháp
- **FALSE POSITIVES**: Có thể có kết quả dương tính giả - luôn xác minh trước khi hành động
- **BACKUP**: LUÔN backup dữ liệu trước khi thực hiện thay đổi

## 📧 Liên Hệ & Hỗ Trợ

Nếu cần hỗ trợ:
1. Đọc kỹ README này
2. Xem báo cáo HTML - có hướng dẫn chi tiết
3. Google tên file/error message
4. Tham khảo chuyên gia IT/bảo mật

## 🔐 Bảo Mật & Privacy

- **DỮ LIỆU**: Tool này KHÔNG gửi dữ liệu đi đâu cả
- **LOCAL**: Tất cả xử lý đều local trên máy bạn
- **BÁO CÁO**: Báo cáo lưu local, bạn kiểm soát hoàn toàn
- **OPEN SOURCE**: Code công khai, có thể review

## 📝 License

MIT License - Tự do sử dụng, sửa đổi, phân phối.

---

**Made with ❤️ for Windows Security**

**🛡️ Stay Safe, Stay Secure! 🛡️**
