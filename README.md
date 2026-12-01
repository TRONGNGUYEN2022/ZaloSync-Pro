# 🛡️ ZaloSync Pro AIO v1.4 Hardened

Công cụ PowerShell + Web UI cục bộ (`http://localhost:18950`) dành cho người dùng cuối giúp giải phóng ổ `C:`, tự chọn Google Drive cá nhân, đồng bộ sống mỗi 30 phút bằng VSS và khôi phục 1-Click.

## 🔐 4 lớp bảo mật mới ở phiên bản v1.4 Hardened
1. **CSRF Token 256-bit & kiểm tra chặt `Host` / `Origin`:** Mọi yêu cầu tới `/api/*` bắt buộc gửi kèm header `X-ZaloSync-Token` ngẫu nhiên theo phiên; từ chối toàn bộ request lạ từ website bên ngoài hoặc DNS Rebinding (`403 Forbidden`).
2. **Kiểm duyệt đầu vào & loại bỏ `cmd.exe` chống Command Injection:** Rà soát chặt định dạng ổ đĩa, tên thư mục và đường dẫn Drive (cấm `..`, `--flag`, metacharacters); tạo và gỡ NTFS Junction trực tiếp bằng PowerShell/.NET (`New-Item -ItemType Junction`, `[System.IO.Directory]::Delete`).
3. **Khóa cứng quyền NTFS (`icacls`) bằng Well-Known SID:** Toàn bộ `C:\ProgramData\ZaloSyncPro` (chứa `rclone.conf`, `vss_sync_worker.ps1` và file tạm chạy của Launcher) được gỡ thừa kế quyền, chỉ cấp quyền cho `SYSTEM` (`*S-1-5-18`) và `Administrators` (`*S-1-5-32-544`). Cả `ZaloSync_Launcher.exe` lẫn `.bat` đều không còn dùng `%TEMP%` để chống tấn công đánh tráo file tạm (TOCTOU).
4. **Tự động tắt máy chủ Web UI khi nhàn rỗi:** Sau **20 phút** không có thao tác (và không có phiên đồng bộ/đăng nhập nào đang chạy), cổng `18950` tự đóng lại để thu hẹp tối đa bề mặt tấn công.

---

## 📁 Cấu trúc bộ tệp

```text
ZaloSync_Pro_v1.4_Hardened/
├── index.html                   # Trang GitHub Pages v1.4 (tải .exe Releases, dự phòng .bat, copy lệnh 1-Click)
├── ZaloSync_AIO.ps1             # Lõi PowerShell + Web UI 5 Tab v1.4 Hardened (chuẩn UTF-8 with BOM)
├── ZaloSync_Launcher.bat        # Bộ khởi chạy dự phòng (.bat) đã khóa icacls & bỏ %TEMP%
├── README.md                    # Tài liệu hướng dẫn triển khai
└── Build_Launcher_EXE/          # Bộ biên dịch ZaloSync_Launcher.exe (~20 KB) bằng csc.exe có sẵn
    ├── ZaloSync_Launcher.cs
    ├── app.manifest
    └── build_exe.bat
```

---

## 🚀 Hướng dẫn triển khai GitHub Pages & GitHub Releases

1. **Bật bảo mật tài khoản GitHub:** Bật xác thực 2 lớp (**2FA**) và bảo vệ nhánh `main` để chống thay đổi trái phép mã nguồn phát hành.
2. **Đẩy tệp lên nhánh `main`:** Tải `index.html`, `ZaloSync_AIO.ps1`, `ZaloSync_Launcher.bat` và `README.md` lên kho `ZaloSync-Pro`, bật **Settings → Pages (`main` / `(root)`)**.
3. **Biên dịch `ZaloSync_Launcher.exe`:** Vào thư mục `Build_Launcher_EXE` (có thể chép `app.ico` riêng vào đây), nhấp đúp **`build_exe.bat`** để xuất tệp `.exe`.
4. **Đăng lên GitHub Releases:** Tạo Release tag `v1.4`, đính kèm **`ZaloSync_Launcher.exe`** và bấm **Publish release** để nút tải trên `index.html` tự nhận bản mới nhất.
