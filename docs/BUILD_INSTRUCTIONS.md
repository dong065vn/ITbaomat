# 🔨 Hướng Dẫn Build Ứng Dụng

## ✅ Yêu Cầu

- Python 3.7+
- PyInstaller
- Windows OS

## 📦 Cài Đặt PyInstaller

```bash
pip install pyinstaller
```

## 🚀 Build Ứng Dụng

### Cách 1: Sử dụng Spec File (Khuyến nghị)

```bash
# Build với file spec đã cấu hình sẵn
python -m PyInstaller build_app.spec --clean
```

### Cách 2: Build Trực Tiếp

```bash
# Build onedir (nhiều files)
python -m PyInstaller main_gui.py ^
    --name="SysinternalsSecurityScanner" ^
    --windowed ^
    --icon=icon.ico ^
    --add-data "sysinternals_config.json;." ^
    --add-data "SysinternalsSuite;SysinternalsSuite" ^
    --uac-admin ^
    --clean
```

### Cách 3: Build Single File (Một file duy nhất)

```bash
python -m PyInstaller main_gui.py ^
    --name="SysinternalsSecurityScanner" ^
    --onefile ^
    --windowed ^
    --icon=icon.ico ^
    --add-data "sysinternals_config.json;." ^
    --add-data "SysinternalsSuite;SysinternalsSuite" ^
    --uac-admin ^
    --clean
```

**Lưu ý**: Build `--onefile` sẽ tạo 1 file .exe duy nhất nhưng khởi động chậm hơn và có thể bị antivirus false positive.

## 📂 Kết Quả Build

Sau khi build xong, bạn sẽ có:

```
ITbaomat/
├── dist/
│   └── SysinternalsSecurityScanner/
│       ├── SysinternalsSecurityScanner.exe  ← File chạy chính
│       ├── RUN_AS_ADMIN.bat                 ← Script chạy với admin
│       ├── HUONG_DAN_SU_DUNG.txt           ← Hướng dẫn
│       └── _internal/                       ← Dependencies
│           ├── sysinternals_config.json
│           ├── SysinternalsSuite/
│           └── [Python DLLs...]
├── build/                                   ← Temp files (có thể xóa)
└── build_app.spec                           ← PyInstaller spec file
```

## 🎁 Đóng Gói Để Phân Phối

### Cách 1: Tạo ZIP File

```bash
# Windows
cd dist
tar -a -c -f SysinternalsSecurityScanner_v1.0.zip SysinternalsSecurityScanner

# Hoặc dùng 7-Zip, WinRAR
```

### Cách 2: Tạo Installer (Nâng Cao)

Sử dụng Inno Setup hoặc NSIS để tạo installer .exe

**Inno Setup Script Example:**

```iss
[Setup]
AppName=Sysinternals Security Scanner
AppVersion=1.0
DefaultDirName={pf}\SysinternalsScanner
DefaultGroupName=Security Tools
OutputDir=installer
OutputBaseFilename=SysinternalsSecurityScanner_Setup
PrivilegesRequired=admin

[Files]
Source: "dist\SysinternalsSecurityScanner\*"; DestDir: "{app}"; Flags: recursesubdirs

[Icons]
Name: "{group}\Sysinternals Security Scanner"; Filename: "{app}\SysinternalsSecurityScanner.exe"
Name: "{commondesktop}\Sysinternals Security Scanner"; Filename: "{app}\SysinternalsSecurityScanner.exe"
```

## 🔍 Kiểm Tra Build

Trước khi phân phối, kiểm tra:

1. ✅ Chạy được trên máy không cài Python
2. ✅ UAC request admin rights
3. ✅ Tất cả tabs hiển thị đúng
4. ✅ Quét thành công
5. ✅ Tạo báo cáo được
6. ✅ SysinternalsSuite tools hoạt động

## ⚠️ Xử Lý Vấn Đề

### Antivirus False Positive

Một số antivirus có thể chặn PyInstaller exe. Giải pháp:

1. **Code Signing**: Ký số ứng dụng với certificate hợp lệ
2. **VirusTotal**: Upload và báo false positive
3. **Whitelist**: Thêm vào exception của antivirus

### Build Bị Lỗi

```bash
# Xóa cache và build lại
python -m PyInstaller --clean build_app.spec

# Xóa hoàn toàn
rmdir /s /q build dist
del *.spec
python -m PyInstaller build_app.spec
```

### File Quá Lớn

Build hiện tại ~100-150MB vì bao gồm:
- Python runtime (~30MB)
- Tkinter (~40MB)
- Sysinternals Suite (~130MB)

Để giảm size:
1. Exclude unused modules
2. UPX compression (đã enable)
3. Không bundle SysinternalsSuite (download riêng)

## 📊 So Sánh Build Methods

| Method | Size | Startup | Antivirus FP | Khuyến nghị |
|--------|------|---------|--------------|-------------|
| Onedir | 150MB | Nhanh | Thấp | ✅ Tốt nhất |
| Onefile | 150MB | Chậm | Cao | ❌ Không khuyến nghị |
| Script | 1MB | Nhanh | Không | ⚠️ Cần Python |

## 🔐 Code Signing (Tùy Chọn)

Để ký số ứng dụng:

```bash
# Sử dụng signtool (Windows SDK)
signtool sign /f certificate.pfx /p password /t http://timestamp.digicert.com dist\SysinternalsSecurityScanner\SysinternalsSecurityScanner.exe
```

## 📝 Checklist Trước Khi Release

- [ ] Test trên Windows 10/11
- [ ] Test với và không có quyền Admin
- [ ] Test antivirus scan
- [ ] Tạo README và hướng dẫn
- [ ] Tạo changelog
- [ ] Code signing (nếu có)
- [ ] Upload lên VirusTotal
- [ ] Tạo release notes
- [ ] Backup source code

## 🎉 Hoàn Thành!

Giờ bạn có thể:
1. Zip thư mục `dist/SysinternalsSecurityScanner`
2. Upload lên Google Drive, Dropbox, etc.
3. Chia sẻ với người dùng
4. Họ chỉ cần extract và chạy `RUN_AS_ADMIN.bat`

---

**Made with ❤️ for Windows Security**
