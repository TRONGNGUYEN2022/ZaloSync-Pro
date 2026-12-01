@echo off
chcp 65001 >nul
setlocal EnableExtensions
title ZaloSync Pro AIO v1.4 Hardened - 1-Click Launcher
color 0B

:: ============================================================================
:: CAU HINH DUONG DAN GITHUB PAGES (SUA LAI NEU TEN REPO KHAC)
:: ============================================================================
set "SCRIPT_URL=https://trongnguyen2022.github.io/ZaloSync-Pro/ZaloSync_AIO.ps1"
set "APP_DIR=C:\ProgramData\ZaloSyncPro"
set "SECURE_PS1=%APP_DIR%\ZaloSync_AIO_Run.ps1"
set "LOCAL_PS1=%~dp0ZaloSync_AIO.ps1"
set "BAT_SELF=%~f0"

:: ============================================================================
:: 1. TU DONG KIEM TRA VA XIN QUYEN ADMINISTRATOR (UAC)
:: ============================================================================
fltmc >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo [!] Dang yeu cau quyen Administrator ^(hay bam YES o cua so UAC^)...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:BAT_SELF -Verb RunAs"
    exit /b
)

cls
echo =======================================================================
echo          ZALOSYNC PRO AIO v1.4 HARDENED - 1-CLICK LAUNCHER
echo =======================================================================
echo.

:: ============================================================================
:: 2. TAO VA KHOA QUYEN NTFS THU MUC HE THONG (CHONG TRAO FILE TAM)
:: ============================================================================
if not exist "%APP_DIR%" mkdir "%APP_DIR%" >nul 2>&1
icacls "%APP_DIR%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /T /C >nul 2>&1

echo [*] Dang tai phien ban moi nhat tu GitHub Pages vao thu muc bao mat...
echo     Nguon: %SCRIPT_URL%
echo.

if exist "%SECURE_PS1%" del /f /q "%SECURE_PS1%" >nul 2>&1

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ErrorActionPreference = 'Stop'; " ^
  "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; " ^
  "$url = $env:SCRIPT_URL + '?t=' + (Get-Date).Ticks; " ^
  "$wc = New-Object System.Net.WebClient; " ^
  "$wc.Encoding = [System.Text.Encoding]::UTF8; " ^
  "$code = $wc.DownloadString($url).TrimStart([char]0xFEFF); " ^
  "$utf8Bom = New-Object System.Text.UTF8Encoding($true); " ^
  "[System.IO.File]::WriteAllText($env:SECURE_PS1, $code, $utf8Bom)"

if exist "%SECURE_PS1%" (
    echo [OK] Tai thanh cong! Dang khoi dong giao dien Web dieu khien...
    echo.
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SECURE_PS1%"
    set "RUN_ERR=%errorlevel%"
    del /f /q "%SECURE_PS1%" >nul 2>&1
    goto :FINISH
)

:: ============================================================================
:: 3. DU PHONG: CHAY FILE CUC BO NEU KHONG TAI DUOC TU MANG
:: ============================================================================
echo [!] Khong ket noi duoc toi GitHub Pages.
if exist "%LOCAL_PS1%" (
    echo [*] Tim thay file ZaloSync_AIO.ps1 cung thu muc. Dang chay ban cuc bo...
    echo.
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%LOCAL_PS1%"
    set "RUN_ERR=%errorlevel%"
    goto :FINISH
)

echo.
echo [LOI] Khong the tai ZaloSync_AIO.ps1. Vui long kiem tra:
echo   1. Ket noi Internet cua may tinh.
echo   2. Duong dan SCRIPT_URL da dung ten kho GitHub Pages chua.
echo   3. Phan mem diet virus / tuong lua co dang chan PowerShell khong.
echo.
pause
exit /b 1

:FINISH
if not "%RUN_ERR%"=="0" (
    echo.
    echo [!] Chuong trinh ket thuc voi ma loi: %RUN_ERR%
    pause
)
exit /b %RUN_ERR%
