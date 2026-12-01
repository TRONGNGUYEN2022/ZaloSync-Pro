<#
.SYNOPSIS
    ZaloSync Pro AIO v1.4 Hardened - Bảo mật toàn diện (CSRF Token, Chống Command Injection, Khóa NTFS icacls, Tự tắt khi nhàn rỗi)
.NOTES
    Yêu cầu: Windows 10/11 PowerShell 5.1+ chạy với quyền Administrator (để tạo Volume Shadow Copy & khóa quyền NTFS).
#>

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Stop"

# ==============================================================================
# 1. KIỂM TRA QUYỀN ADMINISTRATOR (BẮT BUỘC CHO VSS, ICACLS & TASK SCHEDULER)
# ==============================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($PSCommandPath) {
        Write-Host "[!] Đang yêu cầu quyền Administrator để hỗ trợ chụp VSS & Bảo mật NTFS..." -ForegroundColor Yellow
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        exit
    } else {
        Write-Host "=================================================================" -ForegroundColor Red
        Write-Host " [LOI] CAN CHAY POWERSHELL VOI QUYEN ADMINISTRATOR (RUN AS ADMIN)" -ForegroundColor Red
        Write-Host " Tinh nang chup anh o dia VSS 30 phut & khoa quyen icacls can quyen Admin." -ForegroundColor Yellow
        Write-Host " Hay mo Windows PowerShell (Admin) va chay lai lenh nay!" -ForegroundColor White
        Write-Host "=================================================================" -ForegroundColor Red
        Read-Host "Nhan Enter de thoat"
        exit 1
    }
}

# ==============================================================================
# 2. CẤU HÌNH ĐƯỜNG DẪN, KHÓA QUYỀN NTFS (ICACLS) & CSRF SESSION TOKEN
# ==============================================================================
$AppDir             = "C:\ProgramData\ZaloSyncPro"
$ConfigPath         = Join-Path $AppDir "config.json"
$ExcludePath        = Join-Path $AppDir "exclude.txt"
$RcloneExe          = Join-Path $AppDir "rclone.exe"
$RcloneConf         = Join-Path $AppDir "rclone.conf"
$WorkerScript       = Join-Path $AppDir "vss_sync_worker.ps1"
$RestoreScript      = Join-Path $AppDir "restore_worker.ps1"
$RestoreJob         = Join-Path $AppDir "restore_job.json"
$LogFile            = Join-Path $AppDir "sync.log"
$LockFile           = Join-Path $AppDir "sync.lock"
$AuthOutLog         = Join-Path $AppDir "auth_out.log"
$AuthErrLog         = Join-Path $AppDir "auth_err.log"
$TaskName           = "ZaloSyncPro_VSS_AutoSync"
$Port               = 18950
$IdleTimeoutMinutes = 20

$DefaultZaloPC = Join-Path $env:LOCALAPPDATA "ZaloPC"
$DefaultRecv   = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "Zalo Received Files"

$script:AuthProcId = $null

function Protect-AppDirectory($DirPath) {
    if (-not (Test-Path -LiteralPath $DirPath)) {
        New-Item -ItemType Directory -Path $DirPath -Force | Out-Null
    }
    # Khóa cứng NTFS bằng Well-Known SID: chỉ SYSTEM (*S-1-5-18) và Administrators (*S-1-5-32-544) được quyền đọc/ghi
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & icacls.exe $DirPath /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /T /C 2>$null | Out-Null
    $ErrorActionPreference = $prev
}

Protect-AppDirectory $AppDir

# Sinh CSRF Token ngẫu nhiên 256-bit (64 ký tự hex) duy nhất cho mỗi phiên chạy
$rngBytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($rngBytes)
$rng.Dispose()
$SessionToken = ([System.BitConverter]::ToString($rngBytes) -replace '-', '').ToLowerInvariant()

$DefaultExcludes = @"
# Bo loc cache Zalo PC (Chromium / Electron)
**/Cache/**
**/Cache_Data/**
**/Code Cache/**
**/GPUCache/**
**/GrShaderCache/**
**/ShaderCache/**
**/DawnCache/**
**/DawnGraphiteCache/**
**/DawnWebGPUCache/**
**/Service Worker/CacheStorage/**
**/Service Worker/ScriptCache/**
**/Crashpad/**
**/logs/**
**/log/**
**/tmp/**
**/temp/**
**/Temp/**
**/zalo-update/**
**/Updates/**
**/*.log
**/*.tmp
**/LOCK
**/lockfile
**/SingletonLock
**/SingletonCookie
**/SingletonSocket
"@

if (-not (Test-Path $ExcludePath)) {
    [System.IO.File]::WriteAllText($ExcludePath, $DefaultExcludes, [System.Text.UTF8Encoding]::new($false))
}

function Save-AppConfig($cfg) {
    $json = $cfg | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($ConfigPath, $json, [System.Text.UTF8Encoding]::new($false))
}

function Get-AppConfig {
    if (Test-Path $ConfigPath) {
        try {
            $cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $changed = $false
            if ($null -eq $cfg.PSObject.Properties['VersionRetentionDays']) {
                $cfg | Add-Member -MemberType NoteProperty -Name 'VersionRetentionDays' -Value 7
                $changed = $true
            }
            if ($null -eq $cfg.PSObject.Properties['PermanentDeleteVersions']) {
                $cfg | Add-Member -MemberType NoteProperty -Name 'PermanentDeleteVersions' -Value $true
                $changed = $true
            }
            if ($null -eq $cfg.PSObject.Properties['DriveScope']) {
                $cfg | Add-Member -MemberType NoteProperty -Name 'DriveScope' -Value 'drive'
                $changed = $true
            }
            if ($changed) { Save-AppConfig $cfg }
            return $cfg
        } catch {}
    }
    $cfg = [PSCustomObject]@{
        ZaloPCPath              = $DefaultZaloPC
        ReceivedFilesPath       = $DefaultRecv
        RemoteName              = "gdrive"
        RemoteFolder            = "ZaloSyncPro_Backup"
        DriveScope              = "drive"
        IntervalMinutes         = 30
        SyncReceivedFiles       = $true
        EnableBackupDir         = $true
        VersionRetentionDays    = 7
        PermanentDeleteVersions = $true
    }
    Save-AppConfig $cfg
    return $cfg
}

# ==============================================================================
# 3. KIỂM DUYỆT ĐẦU VÀO NGHIÊM NGẶT (CHỐNG COMMAND / ARGUMENT INJECTION)
# ==============================================================================
function Test-SafeDriveLetter($val) {
    return ([string]$val -match '^[A-Za-z]:$')
}

function Test-SafeFolderName($val) {
    $s = [string]$val
    if ([string]::IsNullOrWhiteSpace($s)) { return $false }
    if ($s.Length -gt 80) { return $false }
    if ($s -match '\.\.' -or $s.StartsWith('.') -or $s.EndsWith('.') -or $s.StartsWith(' ') -or $s.EndsWith(' ')) { return $false }
    return ($s -match '^[a-zA-Z0-9 _\-\.]+$')
}

function Test-SafeRemotePath($val) {
    $s = ([string]$val).Trim().Trim('/')
    if ([string]::IsNullOrWhiteSpace($s)) { return $false }
    if ($s.Length -gt 240) { return $false }
    # Chặn argument injection (--flag), path traversal (..), ký tự điều khiển & shell metacharacters
    if ($s.StartsWith('-') -or $s -match '\.\.' -or $s -match '[\x00-\x1F\\:\*\?"<>\|&;`\$]') { return $false }
    return $true
}

function Test-SafeLocalPath($val) {
    $s = ([string]$val).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $false }
    if ($s.Length -gt 240) { return $false }
    if ($s -notmatch '^[A-Za-z]:\\') { return $false }
    if ($s -match '\.\.' -or $s -match '[\x00-\x1F"\*\?<>\|&;`\$]') { return $false }
    return $true
}

function Remove-JunctionSafe($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $it = Get-Item -LiteralPath $Path -Force
    if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        # Xóa trực tiếp ReparsePoint bằng .NET (không gọi cmd.exe, không xóa dữ liệu bên trong đích)
        [System.IO.Directory]::Delete($Path, $false)
    }
}

function New-JunctionSafe($LinkPath, $TargetPath) {
    # Tạo NTFS Junction trực tiếp bằng PowerShell 5.1+ Native (không gọi cmd.exe)
    New-Item -ItemType Junction -Path $LinkPath -Target $TargetPath -Force | Out-Null
}

# ==============================================================================
# 4. CÁC HÀM LÕI HỆ THỐNG (JUNCTION, RCLONE, OAUTH MULTI-PROFILE, DRIVE API)
# ==============================================================================
function Read-SharedTextFile($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return "" }
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        $txt = $sr.ReadToEnd()
        $sr.Close()
        $fs.Close()
        return $txt
    } catch { return "" }
}

function Resolve-RealPath($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $Path }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        $t = $item.Target
        if ($t -is [Array]) { $t = $t[0] }
        if ($t) { return ($t -replace '^\\\?\?\\', '') }
    }
    return $item.FullName
}

function Test-IsJunction($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Get-FolderSizeMB($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    try {
        $sum = (Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        if (-not $sum) { return 0 }
        return [math]::Round($sum / 1MB, 1)
    } catch { return 0 }
}

function Get-NtfsDrives {
    $drives = @()
    Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
        if ($_.FileSystem -eq "NTFS") {
            $drives += [PSCustomObject]@{
                Letter   = $_.DeviceID
                Label    = if ($_.VolumeName) { $_.VolumeName } else { "Local Disk" }
                FreeGB   = [math]::Round($_.FreeSpace / 1GB, 2)
                TotalGB  = [math]::Round($_.Size / 1GB, 2)
            }
        }
    }
    return ,$drives
}

function Get-RcloneRemoteConnected($remoteName) {
    if (-not (Test-Path $RcloneExe) -or -not (Test-Path $RcloneConf)) { return $false }
    try {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $out = & $RcloneExe listremotes --config $RcloneConf 2>$null
        $ErrorActionPreference = $prev
        return ($out -contains "$remoteName`:")
    } catch { return $false }
}

function Stop-PendingAuthProcess {
    if ($script:AuthProcId) {
        try {
            $p = Get-Process -Id $script:AuthProcId -ErrorAction SilentlyContinue
            if ($p) { Stop-Process -Id $script:AuthProcId -Force -ErrorAction SilentlyContinue }
        } catch {}
        $script:AuthProcId = $null
    }
    try {
        Get-WmiObject Win32_Process -Filter "Name='rclone.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.CommandLine -and ($_.CommandLine -like "*config create*" -or $_.CommandLine -like "*authorize*")) {
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {}
}

function Get-AuthState {
    $running = $false
    if ($script:AuthProcId) {
        $p = Get-Process -Id $script:AuthProcId -ErrorAction SilentlyContinue
        if ($p) { $running = $true } else { $script:AuthProcId = $null }
    }
    $combined = (Read-SharedTextFile $AuthOutLog) + "`n" + (Read-SharedTextFile $AuthErrLog)
    $authUrl = ""
    if ($combined -match '(http://127\.0\.0\.1:\d+/auth\?[^\s"<>]+)') {
        $authUrl = $matches[1].Trim()
    }
    return [PSCustomObject]@{
        inProgress = $running
        authUrl    = $authUrl
    }
}

function Get-DriveTokenFromConfig($remoteName) {
    if (-not (Test-Path $RcloneConf)) { return $null }
    try {
        $lines = Get-Content -LiteralPath $RcloneConf -Encoding UTF8
        $inSec = $false
        $scopeVal = "drive"
        $tokenJson = $null
        foreach ($line in $lines) {
            $t = $line.Trim()
            if ($t -match '^\[(.+)\]$') {
                $inSec = ($matches[1] -eq $remoteName)
                continue
            }
            if ($inSec) {
                if ($t -match '^scope\s*=\s*(.+)$') { $scopeVal = $matches[1].Trim() }
                if ($t -match '^token\s*=\s*(\{.+\})$') { $tokenJson = $matches[1].Trim() }
            }
        }
        if ($tokenJson) {
            $tok = $tokenJson | ConvertFrom-Json
            return [PSCustomObject]@{
                accessToken = $tok.access_token
                scope       = $scopeVal
            }
        }
    } catch {}
    return $null
}

function Get-DriveAccountInfo($remoteName) {
    $result = [PSCustomObject]@{
        connected   = $false
        email       = ""
        displayName = ""
        scope       = "drive"
        totalGB     = 0
        usedGB      = 0
        freeGB      = 0
        usedPct     = 0
        unlimited   = $false
        error       = ""
    }

    if (-not (Get-RcloneRemoteConnected $remoteName)) {
        return $result
    }
    $result.connected = $true

    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $rawAbout = & $RcloneExe about "$remoteName`:" --config $RcloneConf --json 2>$null
        $aboutCode = $LASTEXITCODE
        if ($aboutCode -eq 0 -and $rawAbout) {
            $ab = ($rawAbout -join "") | ConvertFrom-Json
            if ($null -ne $ab.PSObject.Properties['total'] -and [double]$ab.total -gt 0) {
                $result.totalGB = [math]::Round(([double]$ab.total / 1GB), 2)
                $result.usedGB  = [math]::Round(([double]$ab.used / 1GB), 2)
                if ($null -ne $ab.PSObject.Properties['free']) {
                    $result.freeGB = [math]::Round(([double]$ab.free / 1GB), 2)
                } else {
                    $result.freeGB = [math]::Max(0, [math]::Round(($result.totalGB - $result.usedGB), 2))
                }
                $result.usedPct = [math]::Min(100, [math]::Round(([double]$ab.used / [double]$ab.total) * 100, 1))
            } else {
                $result.unlimited = $true
                if ($null -ne $ab.PSObject.Properties['used']) {
                    $result.usedGB = [math]::Round(([double]$ab.used / 1GB), 2)
                }
            }
        }
    } catch {}
    $ErrorActionPreference = $prev

    $tokInfo = Get-DriveTokenFromConfig $remoteName
    if ($tokInfo) {
        $result.scope = $tokInfo.scope
        if ($tokInfo.accessToken) {
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                $headers = @{ Authorization = "Bearer $($tokInfo.accessToken)" }
                $apiUrl = "https://www.googleapis.com/drive/v3/about?fields=user(displayName,emailAddress)"
                $gResp = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get -TimeoutSec 8
                if ($gResp -and $gResp.user) {
                    $result.email       = [string]$gResp.user.emailAddress
                    $result.displayName = [string]$gResp.user.displayName
                }
            } catch {
                $result.error = "Không đọc được thông tin email (Drive vẫn kết nối bình thường)."
            }
        }
    }

    return $result
}

function Get-RemoteFolderSize($remoteTarget) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $raw = & $RcloneExe size $remoteTarget --config $RcloneConf --json 2>$null
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($code -ne 0 -or -not $raw) {
            return [PSCustomObject]@{ exists = $false; count = 0; sizeMB = 0 }
        }
        $obj = ($raw -join "") | ConvertFrom-Json
        return [PSCustomObject]@{
            exists = $true
            count  = [int]$obj.count
            sizeMB = [math]::Round(($obj.bytes / 1MB), 1)
        }
    } catch {
        $ErrorActionPreference = $prev
        return [PSCustomObject]@{ exists = $false; count = 0; sizeMB = 0 }
    }
}

function Get-TaskStatus {
    try {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $raw = & schtasks.exe /Query /TN $TaskName /FO LIST 2>$null
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($code -ne 0) { return @{ Exists = $false; NextRun = "Chưa kích hoạt"; Status = "Tắt" } }
        $nextRun = ($raw | Select-String "Next Run Time:" | ForEach-Object { $_.ToString().Split(":", 2)[1].Trim() }) | Select-Object -First 1
        $status  = ($raw | Select-String "^Status:" | ForEach-Object { $_.ToString().Split(":", 2)[1].Trim() }) | Select-Object -First 1
        return @{ Exists = $true; NextRun = $nextRun; Status = $status }
    } catch {
        return @{ Exists = $false; NextRun = "Chưa kích hoạt"; Status = "Tắt" }
    }
}

function Get-SyncRunning {
    if (-not (Test-Path $LockFile)) { return $false }
    try {
        $pidVal = (Get-Content -LiteralPath $LockFile -Raw).Trim()
        if ($pidVal -match '^\d+$') {
            $p = Get-Process -Id ([int]$pidVal) -ErrorAction SilentlyContinue
            if ($p) { return $true }
        }
        Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue
        return $false
    } catch { return $false }
}

# Worker 1: Đồng bộ VSS 30 phút + Tự động dọn _Versions quá hạn (Hardened)
function Write-VssWorkerScript {
    $workerCode = @'
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$AppDir      = "C:\ProgramData\ZaloSyncPro"
$ConfigPath  = Join-Path $AppDir "config.json"
$ExcludePath = Join-Path $AppDir "exclude.txt"
$RcloneExe   = Join-Path $AppDir "rclone.exe"
$RcloneConf  = Join-Path $AppDir "rclone.conf"
$LogFile     = Join-Path $AppDir "sync.log"
$LockFile    = Join-Path $AppDir "sync.lock"
$MountPoint  = Join-Path $AppDir "vss_mount"

function Write-Log($msg) {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -LiteralPath $LogFile -Value "[$ts] $msg" -Encoding UTF8
}

if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 2MB)) {
    $tail = Get-Content -LiteralPath $LogFile -Tail 400 -Encoding UTF8
    Set-Content -LiteralPath $LogFile -Value $tail -Encoding UTF8
}

if (Test-Path $LockFile) {
    $oldPid = (Get-Content -LiteralPath $LockFile -Raw -ErrorAction SilentlyContinue).Trim()
    if ($oldPid -match '^\d+$' -and (Get-Process -Id ([int]$oldPid) -ErrorAction SilentlyContinue)) {
        Write-Log "[BO QUA] Phien dong bo/khoi phuc truoc (PID $oldPid) van dang chay."
        exit 0
    }
}
Set-Content -LiteralPath $LockFile -Value $PID -Encoding ASCII

$shadow = $null
try {
    if (-not (Test-Path $ConfigPath)) { throw "Khong tim thay file config.json" }
    if (-not (Test-Path $RcloneExe))  { throw "Chua cai dat rclone.exe" }
    if (-not (Test-Path $RcloneConf)) { throw "Chua ket noi tai khoan Google Drive" }

    $cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json

    $rawPath = $cfg.ZaloPCPath
    if (-not (Test-Path -LiteralPath $rawPath)) { throw "Khong tim thay thu muc ZaloPC: $rawPath" }
    $item = Get-Item -LiteralPath $rawPath -Force
    $realPath = $item.FullName
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        $t = $item.Target
        if ($t -is [Array]) { $t = $t[0] }
        if ($t) { $realPath = $t -replace '^\\\?\?\\', '' }
    }

    $driveRoot = [System.IO.Path]::GetPathRoot($realPath)
    $relPath   = $realPath.Substring($driveRoot.Length).TrimStart('\')
    $stamp     = Get-Date -Format "yyyy-MM-dd_HHmm"

    Write-Log "=== BAT DAU DONG BO VSS (v1.4 Hardened) ==="
    Write-Log "Nguon that: $realPath (O dia VSS: $driveRoot)"

    $vssSvc = Get-Service -Name "VSS" -ErrorAction SilentlyContinue
    if ($vssSvc -and $vssSvc.StartType -eq "Disabled") {
        Set-Service -Name "VSS" -StartupType Manual
    }

    $vssClass = [WMIClass]"root\cimv2:Win32_ShadowCopy"
    $res = $vssClass.Create($driveRoot, "ClientAccessible")
    if ($res.ReturnValue -ne 0) {
        throw "Tao VSS Shadow Copy that bai (Ma loi: $($res.ReturnValue))"
    }

    $shadow = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $res.ShadowID }
    if (-not $shadow) { throw "Khong truy xuat duoc doi tuong VSS vua tao." }

    $deviceObj = $shadow.DeviceObject.TrimEnd('\') + "\"
    if ($deviceObj -notmatch '^\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+\\$') {
        throw "Duong dan VSS DeviceObject khong hop le: $deviceObj"
    }

    if (Test-Path -LiteralPath $MountPoint) {
        [System.IO.Directory]::Delete($MountPoint, $false)
    }
    cmd.exe /c "mklink /D `"$MountPoint`" `"$deviceObj`"" | Out-Null

    $vssSource = Join-Path $MountPoint $relPath
    if (-not (Test-Path -LiteralPath $vssSource)) {
        throw "Khong thay thu muc nguon ben trong VSS mount: $vssSource"
    }

    # 1. Dong bo ZaloPC tu ban chup VSS
    $destZalo = "$($cfg.RemoteName):$($cfg.RemoteFolder)/ZaloPC"
    $argsZalo = @(
        "sync", $vssSource, $destZalo,
        "--config", $RcloneConf,
        "--exclude-from", $ExcludePath,
        "--transfers", "4",
        "--checkers", "8",
        "--fast-list",
        "--stats", "0",
        "--log-level", "INFO",
        "--log-file", $LogFile
    )
    if ($cfg.EnableBackupDir) {
        $argsZalo += @("--backup-dir", "$($cfg.RemoteName):$($cfg.RemoteFolder)/_Versions/$stamp/ZaloPC")
    }

    Write-Log "Dang day ZaloPC (da loc cache) len $destZalo ..."
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $RcloneExe @argsZalo
    $code1 = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    Write-Log "Hoan tat ZaloPC (ExitCode: $code1)"

    # 2. Dong bo Zalo Received Files (neu bat)
    if ($cfg.SyncReceivedFiles -and $cfg.ReceivedFilesPath -and (Test-Path -LiteralPath $cfg.ReceivedFilesPath)) {
        $destRecv = "$($cfg.RemoteName):$($cfg.RemoteFolder)/Zalo_Received_Files"
        $argsRecv = @(
            "copy", $cfg.ReceivedFilesPath, $destRecv,
            "--config", $RcloneConf,
            "--transfers", "4",
            "--checkers", "8",
            "--fast-list",
            "--stats", "0",
            "--log-level", "INFO",
            "--log-file", $LogFile
        )
        Write-Log "Dang dong bo Zalo Received Files len $destRecv ..."
        $ErrorActionPreference = "Continue"
        & $RcloneExe @argsRecv
        $code2 = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        Write-Log "Hoan tat Zalo Received Files (ExitCode: $code2)"
    }

    # 3. Tu dong don cac thu muc _Versions cu hon so ngay luu tru (mac dinh 7 ngay)
    $retDays = if ($null -ne $cfg.PSObject.Properties['VersionRetentionDays']) { [int]$cfg.VersionRetentionDays } else { 7 }
    $permDel = if ($null -ne $cfg.PSObject.Properties['PermanentDeleteVersions']) { [bool]$cfg.PermanentDeleteVersions } else { $true }

    if ($cfg.EnableBackupDir -and $retDays -gt 0) {
        $versionsRoot = "$($cfg.RemoteName):$($cfg.RemoteFolder)/_Versions"
        $cutoff = (Get-Date).AddDays(-$retDays)
        Write-Log "Dang quet don dep _Versions cu hon $retDays ngay (truoc $($cutoff.ToString('yyyy-MM-dd HH:mm')))..."

        $ErrorActionPreference = "Continue"
        $dirs = & $RcloneExe lsf $versionsRoot --dirs-only --config $RcloneConf 2>$null
        $lsfCode = $LASTEXITCODE
        $ErrorActionPreference = $prevEap

        if ($lsfCode -eq 0 -and $dirs) {
            $deletedCount = 0
            foreach ($rawDir in $dirs) {
                $dirName = ($rawDir -as [string]).Trim().TrimEnd('/')
                if ($dirName -match '^\d{4}-\d{2}-\d{2}_\d{4}$') {
                    try {
                        $dirDate = [DateTime]::ParseExact($dirName, "yyyy-MM-dd_HHmm", [System.Globalization.CultureInfo]::InvariantCulture)
                        if ($dirDate -lt $cutoff) {
                            $targetDel = "$versionsRoot/$dirName"
                            $purgeArgs = @(
                                "purge", $targetDel,
                                "--config", $RcloneConf,
                                "--log-level", "INFO",
                                "--log-file", $LogFile
                            )
                            if ($permDel) {
                                $purgeArgs += "--drive-use-trash=false"
                            }
                            $delMode = if ($permDel) { "xoa vinh vien" } else { "dua vao Thung rac Drive" }
                            Write-Log "Dang don ban cu: $dirName ($delMode)..."
                            $ErrorActionPreference = "Continue"
                            & $RcloneExe @purgeArgs
                            $pCode = $LASTEXITCODE
                            $ErrorActionPreference = $prevEap
                            if ($pCode -eq 0) {
                                $deletedCount++
                            } else {
                                Write-Log "[CANH BAO] Xoa $dirName tra ve ExitCode: $pCode"
                            }
                        }
                    } catch {
                        Write-Log "[CANH BAO] Bo qua thu muc $dirName (khong dung dinh dang ngay)."
                    }
                }
            }
            if ($deletedCount -gt 0) {
                Write-Log "Da don sach $deletedCount thu muc phien ban cu qua $retDays ngay tren Google Drive."
            } else {
                Write-Log "Khong co phien ban _Versions nao qua han $retDays ngay."
            }
        } else {
            Write-Log "Chua co thu muc _Versions tren Drive hoac khong co phien ban can don."
        }
    }

    Write-Log "=== HOAN THANH PHIEN DONG BO ==="
}
catch {
    Write-Log "[LOI] $($_.Exception.Message)"
}
finally {
    if (Test-Path -LiteralPath $MountPoint) {
        try { [System.IO.Directory]::Delete($MountPoint, $false) } catch {}
    }
    if ($shadow) {
        try {
            $shadow.Delete() | Out-Null
            Write-Log "Da xoa ban chup VSS tam an toan."
        } catch {
            Write-Log "[CANH BAO] Khong xoa duoc VSS tam: $($_.Exception.Message)"
        }
    }
    Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue
}
'@
    [System.IO.File]::WriteAllText($WorkerScript, $workerCode, [System.Text.UTF8Encoding]::new($false))
}

# Worker 2: Khôi phục 1-Click từ Google Drive (Hardened — không dùng cmd.exe)
function Write-RestoreWorkerScript {
    $restoreCode = @'
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$AppDir     = "C:\ProgramData\ZaloSyncPro"
$RestoreJob = Join-Path $AppDir "restore_job.json"
$RcloneExe  = Join-Path $AppDir "rclone.exe"
$RcloneConf = Join-Path $AppDir "rclone.conf"
$LogFile    = Join-Path $AppDir "sync.log"
$LockFile   = Join-Path $AppDir "sync.lock"

function Write-Log($msg) {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -LiteralPath $LogFile -Value "[$ts] $msg" -Encoding UTF8
}

if (Test-Path $LockFile) {
    $oldPid = (Get-Content -LiteralPath $LockFile -Raw -ErrorAction SilentlyContinue).Trim()
    if ($oldPid -match '^\d+$' -and (Get-Process -Id ([int]$oldPid) -ErrorAction SilentlyContinue)) {
        Write-Log "[BO QUA] Dang co tac vu dong bo/khoi phuc khac chay (PID $oldPid)."
        exit 0
    }
}
Set-Content -LiteralPath $LockFile -Value $PID -Encoding ASCII

try {
    if (-not (Test-Path $RestoreJob)) { throw "Khong tim thay restore_job.json" }
    $job = Get-Content -LiteralPath $RestoreJob -Raw -Encoding UTF8 | ConvertFrom-Json

    Write-Log "==================================================="
    Write-Log "=== BAT DAU KHOI PHUC DU LIEU ZALO TU GOOGLE DRIVE ==="
    Write-Log "Che do: $($job.Mode) | Nguon: $($job.RemoteName):$($job.RemoteFolder)"

    $zaloProcs = Get-Process -Name "Zalo*" -ErrorAction SilentlyContinue
    if ($zaloProcs) {
        Write-Log "Dang dong Zalo PC truoc khi khoi phuc..."
        $zaloProcs | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    $zaloLinkPath = $job.ZaloPCPath
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"

    if ($job.Mode -eq "junction") {
        $destDir = Join-Path ($job.TargetDrive + "\") $job.FolderName
        if (-not (Test-Path -LiteralPath $destDir)) {
            New-Item -ItemType Directory -Path $destDir -Force | Out-Null
        }
    } else {
        if (Test-Path -LiteralPath $zaloLinkPath) {
            $it = Get-Item -LiteralPath $zaloLinkPath -Force
            if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                Write-Log "Dang go lien ket Junction cu tai $zaloLinkPath ..."
                [System.IO.Directory]::Delete($zaloLinkPath, $false)
            } else {
                $bakName = (Split-Path $zaloLinkPath -Leaf) + "_pre_restore_" + $stamp
                Write-Log "Sao luu thu muc ZaloPC hien tai thanh: $bakName"
                Rename-Item -LiteralPath $zaloLinkPath -NewName $bakName -ErrorAction Stop
            }
        }
        $parentDir = Split-Path $zaloLinkPath -Parent
        if (-not (Test-Path -LiteralPath $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force | Out-Null }
        New-Item -ItemType Directory -Path $zaloLinkPath -Force | Out-Null
        $destDir = $zaloLinkPath
    }

    $srcZalo = "$($job.RemoteName):$($job.RemoteFolder)/ZaloPC"
    Write-Log "Dang tai $srcZalo --> $destDir ..."
    $argsZalo = @(
        "copy", $srcZalo, $destDir,
        "--config", $RcloneConf,
        "--transfers", "4",
        "--checkers", "8",
        "--fast-list",
        "--stats", "5s",
        "--stats-one-line",
        "--log-level", "INFO",
        "--log-file", $LogFile
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $RcloneExe @argsZalo
    $code1 = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($code1 -ne 0) {
        throw "Tai ZaloPC that bai hoac gian doan (ExitCode: $code1). Ban co the bam Khoi phuc lai de tai tiep."
    }
    Write-Log "Da tai xong toan bo ZaloPC ve: $destDir"

    if ($job.Mode -eq "junction") {
        if (Test-Path -LiteralPath $zaloLinkPath) {
            $it = Get-Item -LiteralPath $zaloLinkPath -Force
            if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                Write-Log "Dang go lien ket Junction cu tai $zaloLinkPath ..."
                [System.IO.Directory]::Delete($zaloLinkPath, $false)
            } else {
                $bakName = (Split-Path $zaloLinkPath -Leaf) + "_pre_restore_" + $stamp
                Write-Log "Sao luu thu muc ZaloPC goc thanh: $bakName"
                Rename-Item -LiteralPath $zaloLinkPath -NewName $bakName -ErrorAction Stop
            }
        }
        $parentDir = Split-Path $zaloLinkPath -Parent
        if (-not (Test-Path -LiteralPath $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force | Out-Null }

        Write-Log "Dang tao lien ket Junction `"$zaloLinkPath`" --> `"$destDir`" ..."
        New-Item -ItemType Junction -Path $zaloLinkPath -Target $destDir -Force | Out-Null
        Write-Log "Tao lien ket Junction thanh cong!"
    }

    if ($job.RestoreReceived -and $job.ReceivedFilesPath) {
        if (-not (Test-Path -LiteralPath $job.ReceivedFilesPath)) {
            New-Item -ItemType Directory -Path $job.ReceivedFilesPath -Force | Out-Null
        }
        $srcRecv = "$($job.RemoteName):$($job.RemoteFolder)/Zalo_Received_Files"
        Write-Log "Dang tai $srcRecv --> $($job.ReceivedFilesPath) ..."
        $argsRecv = @(
            "copy", $srcRecv, $job.ReceivedFilesPath,
            "--config", $RcloneConf,
            "--transfers", "4",
            "--checkers", "8",
            "--fast-list",
            "--stats", "5s",
            "--stats-one-line",
            "--log-level", "INFO",
            "--log-file", $LogFile
        )
        $ErrorActionPreference = "Continue"
        & $RcloneExe @argsRecv
        $code2 = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        Write-Log "Hoan tat Zalo Received Files (ExitCode: $code2)"
    }

    Write-Log "=== KHOI PHUC HOAN TAT! BAN CO THE MO LAI ZALO PC NGAY BAY GIO ==="
}
catch {
    Write-Log "[LOI KHOI PHUC] $($_.Exception.Message)"
}
finally {
    Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue
}
'@
    [System.IO.File]::WriteAllText($RestoreScript, $restoreCode, [System.Text.UTF8Encoding]::new($false))
}

Write-VssWorkerScript
Write-RestoreWorkerScript
Protect-AppDirectory $AppDir

# ==============================================================================
# 5. GIAO DIỆN WEB HTML/CSS/JS NHÚNG TRỰC TIẾP (v1.4 HARDENED + CSRF TOKEN)
# ==============================================================================
$HtmlUI = @'
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ZaloSync Pro AIO v1.4 Hardened — Bảo mật NTFS, CSRF Token & VSS 30 Phút</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8;
    --green: #22c55e; --amber: #f59e0b; --red: #ef4444; --purple: #a855f7;
  }
  * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1040px; margin: 24px auto; padding: 0 16px 40px; }
  header { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
  h1 { margin: 0; font-size: 22px; color: var(--accent); display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .badge { font-size: 12px; padding: 3px 10px; border-radius: 999px; font-weight: 600; background: #16a34a28; color: #4ade80; border: 1px solid #16a34a66; }
  .sec-bar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; justify-content: space-between; background: #052e1644; border: 1px solid #16a34a55; border-radius: 9px; padding: 8px 13px; margin-bottom: 16px; font-size: 12.5px; color: #bbf7d0; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .stat .k { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .5px; }
  .stat .v { font-size: 15px; font-weight: 700; margin-top: 4px; word-break: break-word; }
  .tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
  .tab { background: var(--card); color: var(--muted); border: 1px solid var(--border); padding: 9px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 13.5px; }
  .tab.active { background: var(--accent); color: #082f49; border-color: var(--accent); }
  .tab.restore-tab.active { background: var(--purple); color: #fff; border-color: var(--purple); }
  .panel { display: none; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
  .panel.active { display: block; }
  h2 { margin-top: 0; font-size: 17px; color: #e2e8f0; }
  label { display: block; font-size: 13px; color: var(--muted); margin: 12px 0 5px; font-weight: 600; }
  input[type=text], input[type=number], select, textarea {
    width: 100%; background: #0f172a; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 12px; font-size: 14px;
  }
  textarea { font-family: Consolas, monospace; min-height: 170px; resize: vertical; }
  .row { display: flex; gap: 12px; flex-wrap: wrap; align-items: flex-start; }
  .row > * { flex: 1; min-width: 220px; }
  .input-group { display: flex; gap: 8px; align-items: stretch; }
  .input-group input { flex: 1; min-width: 0; }
  .btn {
    border: none; border-radius: 8px; padding: 9px 15px; font-weight: 700; font-size: 13.8px;
    cursor: pointer; display: inline-flex; align-items: center; gap: 6px; transition: .15s; white-space: nowrap;
  }
  .btn:disabled { opacity: .5; cursor: not-allowed; }
  .btn-primary { background: var(--accent); color: #082f49; }
  .btn-green { background: var(--green); color: #052e16; }
  .btn-amber { background: var(--amber); color: #451a03; }
  .btn-red { background: var(--red); color: #fff; }
  .btn-purple { background: var(--purple); color: #fff; }
  .btn-ghost { background: #334155; color: var(--text); }
  .btn:hover:not(:disabled) { filter: brightness(1.08); }
  .note { background: #0f172a; border-left: 3px solid var(--accent); padding: 10px 14px; border-radius: 6px; font-size: 13px; color: #cbd5e1; margin: 12px 0; }
  .note.warn { border-left-color: var(--amber); }
  .note.purple { border-left-color: var(--purple); }
  .logbox { background: #020617; color: #86efac; font-family: Consolas, monospace; font-size: 12.5px; padding: 12px; border-radius: 8px; border: 1px solid var(--border); height: 280px; overflow: auto; white-space: pre-wrap; }
  .chk { display: flex; align-items: center; gap: 8px; margin-top: 10px; cursor: pointer; font-size: 13.8px; color: var(--text); font-weight: 500; }
  .chk input { width: 17px; height: 17px; flex-shrink: 0; }
  .cloud-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin: 14px 0; }
  .cloud-card { background: #0f172a; border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .cloud-card .t { font-size: 13px; color: var(--muted); font-weight: 600; }
  .cloud-card .b { font-size: 16px; font-weight: 700; margin-top: 4px; }

  .acct-card { background: #0f172a; border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin: 14px 0; }
  .acct-top { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
  .acct-user { display: flex; align-items: center; gap: 12px; }
  .avatar { width: 42px; height: 42px; border-radius: 50%; background: linear-gradient(135deg, #38bdf8, #a855f7); display: grid; place-items: center; font-weight: 800; font-size: 18px; color: #fff; flex-shrink: 0; }
  .acct-name { font-size: 15.5px; font-weight: 700; color: #fff; }
  .acct-email { font-size: 13px; color: var(--accent); }
  .quota-wrap { margin-top: 12px; }
  .quota-meta { display: flex; justify-content: space-between; font-size: 12.5px; color: var(--muted); margin-bottom: 5px; }
  .quota-bar { height: 9px; background: #1e293b; border-radius: 999px; overflow: hidden; border: 1px solid #334155; }
  .quota-fill { height: 100%; background: linear-gradient(90deg, #22c55e, #38bdf8); width: 0%; transition: width .35s; }
  .quota-fill.high { background: linear-gradient(90deg, #f59e0b, #ef4444); }

  .auth-box { display: none; background: #082f4944; border: 1px solid #0284c788; border-radius: 10px; padding: 14px; margin: 14px 0; }
  .auth-link { font-family: Consolas, monospace; font-size: 12.5px; color: #7dd3fc; background: #020617; padding: 8px 10px; border-radius: 7px; border: 1px solid var(--border); overflow-x: auto; white-space: nowrap; }

  .modal-bg { display: none; position: fixed; inset: 0; background: rgba(2, 6, 23, 0.78); z-index: 120; align-items: center; justify-content: center; padding: 16px; }
  .modal-bg.open { display: flex; }
  .modal { background: var(--card); border: 1px solid var(--border); border-radius: 14px; width: 100%; max-width: 580px; padding: 18px; box-shadow: 0 20px 60px #000a; }
  .modal-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
  .modal-head h3 { margin: 0; font-size: 16px; color: var(--accent); }
  .crumb { font-family: Consolas, monospace; font-size: 13px; background: #0f172a; padding: 8px 11px; border-radius: 8px; border: 1px solid var(--border); color: #bae6fd; margin-bottom: 10px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .dir-list { background: #0f172a; border: 1px solid var(--border); border-radius: 9px; height: 240px; overflow: auto; padding: 6px; }
  .dir-item { display: flex; align-items: center; justify-content: space-between; padding: 8px 10px; border-radius: 7px; cursor: pointer; font-size: 14px; }
  .dir-item:hover { background: #1e293b; }
  .dir-item.selected { background: #0284c738; border: 1px solid #38bdf866; }

  #toast { position: fixed; right: 20px; bottom: 20px; background: #0ea5e9; color: #082f49; padding: 12px 18px; border-radius: 10px; font-weight: 700; display: none; box-shadow: 0 10px 25px #0008; max-width: 440px; z-index: 150; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>⚡ ZaloSync Pro AIO <span class="badge">🛡️ v1.4 Hardened</span></h1>
    <div style="display:flex; gap:8px;">
      <button class="btn btn-ghost" onclick="loadStatus(true)">↻ Làm mới</button>
      <button class="btn btn-red" onclick="shutdownApp()">✖ Thoát Tool</button>
    </div>
  </header>

  <div class="sec-bar">
    <span>🛡️ <b>Bảo mật đang bật:</b> CSRF Token 256-bit • Khóa NTFS <code>icacls</code> (chỉ Admin/SYSTEM) • Chống Command Injection</span>
    <span>⏱ Tự tắt Web UI nếu nhàn rỗi <b>__IDLE_MINS__ phút</b></span>
  </div>

  <div class="grid">
    <div class="stat"><div class="k">Vị trí ZaloPC hiện tại</div><div class="v" id="st-zalo">Đang quét...</div></div>
    <div class="stat"><div class="k">Dung lượng ZaloPC</div><div class="v" id="st-size">...</div></div>
    <div class="stat"><div class="k">Google Drive đang kết nối</div><div class="v" id="st-drive">...</div></div>
    <div class="stat"><div class="k">Lịch VSS Tự động</div><div class="v" id="st-task">...</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" onclick="openTab(0, this)">1. Dời ổ (mklink /J)</button>
    <button class="tab" onclick="openTab(1, this)">2. Tài khoản Google Drive</button>
    <button class="tab" onclick="openTab(2, this)">3. Lịch VSS & Lọc rác</button>
    <button class="tab" onclick="openTab(3, this)">4. Đồng bộ & Log</button>
    <button class="tab restore-tab" onclick="openTab(4, this)">5. Khôi phục từ Drive</button>
  </div>

  <!-- TAB 1: DỜI Ổ MKLINK /J -->
  <div class="panel active" id="tab-0">
    <h2>Di chuyển ZaloPC sang ổ đĩa NTFS trống nhiều bằng Junction</h2>
    <div class="note">
      Tool tự động <b>đóng Zalo.exe</b>, chép dữ liệu sang ổ mới bằng <code>robocopy</code>, đổi tên thư mục cũ thành <code>ZaloPC_bak_...</code> để dự phòng rồi mới tạo liên kết NTFS Junction trực tiếp bằng PowerShell (không gọi <code>cmd.exe</code>).
    </div>
    <label>Đường dẫn gốc (Junction sẽ tạo tại đây)</label>
    <input type="text" id="mv-src" readonly>
    <div class="row">
      <div>
        <label>Chọn phân vùng NTFS đích</label>
        <select id="mv-drive"></select>
      </div>
      <div>
        <label>Tên thư mục đích trên ổ mới (chỉ chữ, số, _, -, .)</label>
        <input type="text" id="mv-folder" value="ZaloPC">
      </div>
    </div>
    <div style="margin-top:16px; display:flex; gap:10px; flex-wrap:wrap;">
      <button class="btn btn-primary" id="btn-move" onclick="moveZalo()">🚚 Bắt đầu dời ZaloPC & Tạo Junction</button>
      <button class="btn btn-ghost" onclick="openBackupNotice()">ℹ Cách xóa bản _bak sau khi kiểm tra</button>
    </div>
    <div id="mv-result" class="note" style="display:none; margin-top:14px;"></div>
  </div>

  <!-- TAB 2: TÀI KHOẢN GOOGLE DRIVE CÁ NHÂN -->
  <div class="panel" id="tab-1">
    <h2>Kết nối tài khoản Google Drive cá nhân của bạn</h2>
    <div class="note">
      Mỗi người dùng tự chọn và đăng nhập Gmail của riêng mình. Thư mục <code>C:\ProgramData\ZaloSyncPro</code> chứa <code>rclone.conf</code> đã được khóa quyền NTFS <code>icacls</code> — tài khoản thường và ứng dụng không có quyền Admin không thể đọc trộm.
    </div>

    <div class="acct-card" id="acct-card">
      <div class="acct-top">
        <div class="acct-user">
          <div class="avatar" id="acct-avatar">G</div>
          <div>
            <div class="acct-name" id="acct-name">Chưa đăng nhập Google Drive</div>
            <div class="acct-email" id="acct-email">Bấm tải rclone và đăng nhập tài khoản Gmail bên dưới</div>
          </div>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <button class="btn btn-ghost" id="btn-refresh-acct" onclick="loadAccountInfo()" style="display:none;">↻ Cập nhật dung lượng</button>
          <button class="btn btn-red" id="btn-logout" onclick="logoutDrive()" style="display:none;">🚪 Đăng xuất / Đổi tài khoản</button>
        </div>
      </div>
      <div class="quota-wrap" id="quota-wrap" style="display:none;">
        <div class="quota-meta">
          <span id="quota-text">Đang tải thông tin dung lượng...</span>
          <span id="scope-badge" style="color:#38bdf8; font-weight:600;"></span>
        </div>
        <div class="quota-bar"><div class="quota-fill" id="quota-fill"></div></div>
      </div>
    </div>

    <div class="row">
      <div>
        <label>Phạm vi quyền truy cập Google Drive</label>
        <select id="cfg-scope">
          <option value="drive">Đầy đủ Google Drive — Cho phép duyệt & chọn thư mục có sẵn (Khuyên dùng)</option>
          <option value="drive.file">Riêng tư tối đa (drive.file) — Chỉ truy cập thư mục do chính app tạo ra</option>
        </select>
      </div>
      <div style="padding-top:34px; display:flex; gap:8px; flex-wrap:wrap;">
        <button class="btn btn-primary" id="btn-rclone" onclick="installRclone()">⬇ 1. Tải rclone.exe</button>
        <button class="btn btn-green" id="btn-auth" onclick="authDrive()">🔐 2. Đăng nhập Google Drive</button>
      </div>
    </div>

    <div class="auth-box" id="auth-box">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:8px;">
        <strong style="color:#38bdf8; font-size:13.5px;">⏳ Đang chờ bạn bấm "Cho phép" trên Google...</strong>
        <button class="btn btn-red" onclick="cancelAuth()" style="padding:5px 11px; font-size:12px;">✖ Hủy chờ</button>
      </div>
      <div style="font-size:12.8px; color:#cbd5e1; margin-bottom:8px;">
        Muốn đăng nhập bằng <b>Gmail khác / Profile Chrome khác / Tab Ẩn danh</b>? Bấm <b>Copy link</b> bên dưới rồi dán vào đúng cửa sổ trình duyệt bạn muốn:
      </div>
      <div class="input-group">
        <div class="auth-link" id="auth-url-text" style="flex:1;">Đang khởi tạo link xác thực cục bộ (127.0.0.1:53682)...</div>
        <button class="btn btn-primary" id="btn-copy-auth" onclick="copyAuthUrl()">📋 Copy link</button>
      </div>
    </div>

    <div class="row" style="margin-top:14px;">
      <div>
        <label>Thư mục sao lưu trên Google Drive</label>
        <div class="input-group">
          <input type="text" id="cfg-remotefolder" value="ZaloSyncPro_Backup">
          <button class="btn btn-ghost" onclick="openFolderPicker('cfg-remotefolder')">📂 Chọn trên Drive</button>
        </div>
      </div>
      <div>
        <label>Thư mục Zalo Received Files trên máy</label>
        <input type="text" id="cfg-recvpath">
      </div>
    </div>
    <div style="margin-top:14px;">
      <button class="btn btn-primary" onclick="saveSettings()">💾 Lưu cấu hình đường dẫn</button>
    </div>
  </div>

  <!-- TAB 3: LỊCH VSS 30 PHÚT, TỰ DỌN _VERSIONS & LỌC CACHE -->
  <div class="panel" id="tab-2">
    <h2>Cấu hình Lịch VSS Tự động, Tự dọn _Versions & Bộ lọc Cache</h2>
    <div class="row">
      <div>
        <label>Chu kỳ chụp VSS & Đồng bộ (phút)</label>
        <input type="number" id="cfg-interval" min="10" max="1440" value="30">
      </div>
      <div>
        <label>Tự xóa bản cũ trong _Versions sau (ngày) — nhập 0 để giữ mãi</label>
        <input type="number" id="cfg-retention" min="0" max="365" value="7">
      </div>
    </div>
    <div style="margin-top:8px;">
      <label class="chk"><input type="checkbox" id="cfg-syncrecv" checked> Đồng bộ kèm thư mục <b>Zalo Received Files</b></label>
      <label class="chk"><input type="checkbox" id="cfg-backupdir" checked> Lưu phiên bản cũ vào <code>_Versions</code> trên Drive (chống ghi đè lỗi)</label>
      <label class="chk"><input type="checkbox" id="cfg-permdel" checked> Xóa vĩnh viễn bản <code>_Versions</code> quá hạn không qua Thùng rác Drive (giải phóng dung lượng ngay)</label>
    </div>
    <label>Danh sách thư mục / file rác cần loại trừ (exclude.txt)</label>
    <textarea id="cfg-excludes"></textarea>
    <div style="margin-top:16px; display:flex; gap:10px; flex-wrap:wrap;">
      <button class="btn btn-green" onclick="enableSchedule()">⏰ Lưu & Bật lịch VSS tự động</button>
      <button class="btn btn-red" onclick="disableSchedule()">🛑 Tắt & Gỡ lịch chạy ngầm</button>
    </div>
  </div>

  <!-- TAB 4: ĐỒNG BỘ NGAY & NHẬT KÝ -->
  <div class="panel" id="tab-3">
    <h2>Chạy đồng bộ VSS thủ công & Theo dõi nhật ký trực tiếp</h2>
    <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px;">
      <button class="btn btn-primary" id="btn-syncnow" onclick="runSyncNow()">🚀 Chụp VSS, Đồng bộ & Dọn _Versions ngay</button>
      <button class="btn btn-ghost" onclick="loadLogs()">↻ Tải lại Log</button>
      <button class="btn btn-amber" onclick="clearLogs()">🧹 Xóa trắng Log</button>
    </div>
    <div class="logbox" id="log-view">Đang tải nhật ký...</div>
  </div>

  <!-- TAB 5: KHÔI PHỤC TỪ GOOGLE DRIVE -->
  <div class="panel" id="tab-4">
    <h2>Khôi phục dữ liệu ZaloPC từ Google Drive về máy mới / Windows mới</h2>
    <div class="note purple">
      Khi cài lại Windows hoặc đổi máy: cài Zalo PC xong, vào <b>Tab 2</b> tải <code>rclone</code> và đăng nhập đúng tài khoản Google Drive chứa bản sao lưu, rồi bấm <b>Chọn trên Drive</b> hoặc <b>Kiểm tra bản sao lưu</b> bên dưới. Nếu trên máy đã có <code>ZaloPC</code>, tool tự đổi tên dự phòng thành <code>ZaloPC_pre_restore_...</code>.
    </div>

    <div class="row">
      <div>
        <label>Tên thư mục sao lưu trên Google Drive cần kéo về</label>
        <div class="input-group">
          <input type="text" id="rs-remotefolder" value="ZaloSyncPro_Backup">
          <button class="btn btn-ghost" onclick="openFolderPicker('rs-remotefolder')">📂 Chọn trên Drive</button>
        </div>
      </div>
      <div style="padding-top:34px;">
        <button class="btn btn-primary" id="btn-checkcloud" onclick="checkCloudBackup()">🔍 Kiểm tra bản sao lưu trên Drive</button>
      </div>
    </div>

    <div class="cloud-cards">
      <div class="cloud-card">
        <div class="t">Bản sao lưu ZaloPC trên Drive</div>
        <div class="b" id="rs-cloud-zalo">Chưa kiểm tra</div>
      </div>
      <div class="cloud-card">
        <div class="t">Bản sao lưu Zalo Received Files</div>
        <div class="b" id="rs-cloud-recv">Chưa kiểm tra</div>
      </div>
    </div>

    <label>Vị trí lưu dữ liệu ZaloPC sau khi khôi phục</label>
    <select id="rs-mode" onchange="toggleRestoreMode()">
      <option value="junction">Khôi phục thẳng sang ổ NTFS trống nhiều & tự tạo Junction (Khuyên dùng)</option>
      <option value="default">Khôi phục trực tiếp vào thư mục mặc định (%LOCALAPPDATA%\ZaloPC)</option>
    </select>

    <div class="row" id="rs-junction-box">
      <div>
        <label>Chọn phân vùng NTFS đích</label>
        <select id="rs-drive"></select>
      </div>
      <div>
        <label>Tên thư mục đích trên ổ mới</label>
        <input type="text" id="rs-folder" value="ZaloPC">
      </div>
    </div>

    <label class="chk">
      <input type="checkbox" id="rs-withrecv" checked> Khôi phục kèm thư mục <b>Zalo Received Files</b> về: <span id="rs-recv-label" style="color:#38bdf8"></span>
    </label>

    <div style="margin-top:16px; display:flex; gap:10px; flex-wrap:wrap;">
      <button class="btn btn-purple" id="btn-restore" onclick="startRestore()">📥 1-Click Khôi phục dữ liệu từ Drive ngay</button>
      <button class="btn btn-ghost" onclick="loadLogs()">↻ Cập nhật tiến độ</button>
    </div>

    <label style="margin-top:16px;">Tiến độ khôi phục trực tiếp (tự cập nhật mỗi 3 giây)</label>
    <div class="logbox" id="rs-log-view">Chưa có tiến trình khôi phục nào đang chạy.</div>
  </div>
</div>

<!-- MODAL DUYỆT THƯ MỤC TRÊN GOOGLE DRIVE -->
<div class="modal-bg" id="picker-modal">
  <div class="modal">
    <div class="modal-head">
      <h3>📂 Chọn thư mục trên Google Drive của bạn</h3>
      <button class="btn btn-ghost" onclick="closeFolderPicker()" style="padding:5px 10px;">✖</button>
    </div>
    <div class="crumb">
      <span id="picker-path">/ (Thư mục gốc Drive)</span>
      <button class="btn btn-ghost" onclick="pickerGoUp()" style="padding:4px 10px; font-size:12px;">⬆ Lên 1 cấp</button>
    </div>
    <div class="dir-list" id="picker-list">Đang tải danh sách thư mục...</div>
    <div class="input-group" style="margin-top:10px;">
      <input type="text" id="picker-newname" placeholder="Hoặc nhập tên thư mục mới muốn tạo tại đây...">
      <button class="btn btn-green" onclick="pickerCreateFolder()">➕ Tạo mới</button>
    </div>
    <div style="display:flex; justify-content:flex-end; gap:8px; margin-top:14px;">
      <button class="btn btn-ghost" onclick="closeFolderPicker()">Hủy</button>
      <button class="btn btn-primary" onclick="pickerConfirm()">✔ Chọn thư mục này</button>
    </div>
  </div>
</div>

<div id="toast"></div>

<script>
const $ = id => document.getElementById(id);
const SESSION_TOKEN = "__SESSION_TOKEN__";
let logTimer = null;
let authPollTimer = null;
let lastDriveConnected = null;
let pickerTargetInput = null;
let pickerCurrentPath = "";
let pickerSelectedSub = "";

function toast(msg, isErr=false) {
  const t = $('toast');
  t.textContent = msg;
  t.style.background = isErr ? '#ef4444' : '#38bdf8';
  t.style.color = isErr ? '#fff' : '#082f49';
  t.style.display = 'block';
  clearTimeout(window._tt);
  window._tt = setTimeout(() => t.style.display = 'none', 5000);
}

function openTab(idx, btn) {
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  $('tab-' + idx).classList.add('active');
  if (idx === 3 || idx === 4) loadLogs();
}

function toggleRestoreMode() {
  $('rs-junction-box').style.display = ($('rs-mode').value === 'junction') ? 'flex' : 'none';
}

async function api(url, body=null) {
  const headers = { 'X-ZaloSync-Token': SESSION_TOKEN };
  const opt = { method: body ? 'POST' : 'GET', headers };
  if (body) {
    headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(url, opt);
  if (r.status === 403) {
    throw new Error('Phiên bảo mật không hợp lệ hoặc đã hết hạn. Hãy chạy lại ZaloSync Pro.');
  }
  return await r.json();
}

function fillDriveSelect(selId, drives) {
  const sel = $(selId);
  const prev = sel.value;
  sel.innerHTML = '';
  (drives || []).forEach(dr => {
    const o = document.createElement('option');
    o.value = dr.Letter;
    o.textContent = `${dr.Letter} (${dr.Label}) — Trống ${dr.FreeGB} GB / ${dr.TotalGB} GB`;
    sel.appendChild(o);
  });
  if (prev && Array.from(sel.options).some(o => o.value === prev)) {
    sel.value = prev;
  } else if (sel.options.length > 1) {
    const nonC = Array.from(sel.options).find(o => o.value.toUpperCase() !== 'C:');
    if (nonC) sel.value = nonC.value;
  }
}

async function loadAccountInfo() {
  try {
    const a = await api('/api/rclone/account');
    if (!a.connected) {
      $('acct-avatar').textContent = 'G';
      $('acct-name').textContent = 'Chưa đăng nhập Google Drive';
      $('acct-email').textContent = 'Bấm tải rclone.exe và đăng nhập tài khoản Gmail cá nhân bên dưới';
      $('quota-wrap').style.display = 'none';
      $('btn-logout').style.display = 'none';
      $('btn-refresh-acct').style.display = 'none';
      return;
    }
    const labelName = a.displayName || a.email || 'Tài khoản Google Drive đã kết nối';
    const letter = (a.email || a.displayName || 'G').trim().charAt(0).toUpperCase();
    $('acct-avatar').textContent = letter;
    $('acct-name').textContent = labelName;
    $('acct-email').textContent = a.email ? a.email : 'Đã kết nối thành công (gdrive)';
    $('btn-logout').style.display = 'inline-flex';
    $('btn-refresh-acct').style.display = 'inline-flex';
    $('quota-wrap').style.display = 'block';
    $('scope-badge').textContent = (a.scope === 'drive.file') ? 'Quyền: Riêng tư (drive.file)' : 'Quyền: Đầy đủ (drive)';

    if (a.unlimited) {
      $('quota-text').textContent = `Đã dùng ${a.usedGB} GB (Gói không giới hạn / Shared)`;
      $('quota-fill').style.width = '18%';
      $('quota-fill').classList.remove('high');
    } else if (a.totalGB > 0) {
      $('quota-text').textContent = `Còn trống ${a.freeGB} GB • Đã dùng ${a.usedGB} / ${a.totalGB} GB (${a.usedPct}%)`;
      $('quota-fill').style.width = a.usedPct + '%';
      $('quota-fill').classList.toggle('high', a.usedPct >= 85);
    } else {
      $('quota-text').textContent = 'Đã kết nối Google Drive';
      $('quota-fill').style.width = '0%';
    }

    if (a.email) {
      $('st-drive').innerHTML = `<span style="color:#4ade80">✔ ${a.email}</span><br><small style="color:#94a3b8">${a.totalGB > 0 ? 'Trống ' + a.freeGB + ' GB / ' + a.totalGB + ' GB' : 'Đã kết nối'}</small>`;
    }
  } catch (e) {}
}

async function loadStatus(forceAccount=false) {
  try {
    const d = await api('/api/status');
    $('st-zalo').innerHTML = d.zaloExists
      ? (d.isJunction
          ? `<span style="color:#4ade80">✔ Đã Junction</span><br><small style="color:#94a3b8">${d.realPath}</small>`
          : `<span style="color:#fbbf24">Ổ gốc</span><br><small style="color:#94a3b8">${d.realPath}</small>`)
      : `<span style="color:#94a3b8">Chưa có thư mục ZaloPC</span>`;

    $('st-size').textContent = d.zaloSizeMB + ' MB';

    if (!d.rcloneInstalled) {
      $('st-drive').innerHTML = '<span style="color:#f87171">Chưa tải rclone</span>';
    } else if (!d.driveConnected) {
      $('st-drive').innerHTML = '<span style="color:#fbbf24">Đã có rclone • Chưa đăng nhập</span>';
    } else if (lastDriveConnected !== true) {
      $('st-drive').innerHTML = '<span style="color:#4ade80">✔ Đã kết nối (đang tải Gmail...)</span>';
    }

    $('st-task').innerHTML = d.task.Exists
      ? `<span style="color:#4ade80">✔ Đang bật (${d.config.IntervalMinutes}p)</span><br><small style="color:#94a3b8">Kế tiếp: ${d.task.NextRun}</small>`
      : '<span style="color:#94a3b8">Chưa bật</span>';

    $('mv-src').value = d.config.ZaloPCPath;
    if (!$('cfg-remotefolder').dataset.edited) $('cfg-remotefolder').value = d.config.RemoteFolder;
    if (!$('rs-remotefolder').dataset.edited) $('rs-remotefolder').value = d.config.RemoteFolder;
    $('cfg-recvpath').value = d.config.ReceivedFilesPath;
    $('rs-recv-label').textContent = d.config.ReceivedFilesPath;
    $('cfg-interval').value = d.config.IntervalMinutes;
    $('cfg-retention').value = (d.config.VersionRetentionDays !== undefined && d.config.VersionRetentionDays !== null) ? d.config.VersionRetentionDays : 7;
    $('cfg-scope').value = d.config.DriveScope || 'drive';
    $('cfg-syncrecv').checked = !!d.config.SyncReceivedFiles;
    $('cfg-backupdir').checked = !!d.config.EnableBackupDir;
    $('cfg-permdel').checked = (d.config.PermanentDeleteVersions !== undefined) ? !!d.config.PermanentDeleteVersions : true;
    $('cfg-excludes').value = d.excludes;

    fillDriveSelect('mv-drive', d.drives);
    fillDriveSelect('rs-drive', d.drives);

    $('btn-syncnow').disabled = d.syncRunning;
    $('btn-restore').disabled = d.syncRunning;
    $('btn-syncnow').textContent = d.syncRunning ? '⏳ Đang có tác vụ rclone chạy...' : '🚀 Chụp VSS, Đồng bộ & Dọn _Versions ngay';
    $('btn-restore').textContent = d.syncRunning ? '⏳ Đang kéo dữ liệu từ Google Drive...' : '📥 1-Click Khôi phục dữ liệu từ Drive ngay';

    if (forceAccount || lastDriveConnected !== d.driveConnected) {
      lastDriveConnected = d.driveConnected;
      await loadAccountInfo();
    }
  } catch (e) {
    toast(e.message || 'Không kết nối được máy chủ PowerShell cục bộ (có thể đã tự tắt do nhàn rỗi)!', true);
  }
}

$('cfg-remotefolder').addEventListener('input', () => { $('cfg-remotefolder').dataset.edited = '1'; });
$('rs-remotefolder').addEventListener('input', () => { $('rs-remotefolder').dataset.edited = '1'; });

async function moveZalo() {
  const drive = $('mv-drive').value;
  const folder = $('mv-folder').value.trim();
  if (!drive || !folder) return toast('Vui lòng chọn ổ đĩa và tên thư mục!', true);
  if (!confirm(`Tool sẽ TẮT ZALO, chép dữ liệu sang ${drive}\\${folder} và tạo Junction. Tiếp tục?`)) return;
  $('btn-move').disabled = true;
  toast('Đang tắt Zalo và sao chép dữ liệu, vui lòng chờ...');
  try {
    const res = await api('/api/move', { targetDrive: drive, folderName: folder });
    $('mv-result').style.display = 'block';
    $('mv-result').textContent = res.message;
    toast(res.ok ? 'Dời ZaloPC thành công!' : res.message, !res.ok);
    loadStatus();
  } catch (e) { toast(e.message, true); }
  $('btn-move').disabled = false;
}

function openBackupNotice() {
  alert('Sau khi dời xong, hãy mở lại Zalo PC kiểm tra đầy đủ tin nhắn.\nKhi đã chắc chắn hoạt động bình thường, bạn mở %LOCALAPPDATA% và xóa thư mục ZaloPC_bak_... để giải phóng dung lượng ổ C:.');
}

async function installRclone() {
  $('btn-rclone').disabled = true;
  toast('Đang tải rclone.exe bản chính thức từ downloads.rclone.org...');
  try {
    const res = await api('/api/rclone/install', {});
    toast(res.message, !res.ok);
    loadStatus();
  } catch (e) { toast(e.message, true); }
  $('btn-rclone').disabled = false;
}

async function authDrive() {
  const scope = $('cfg-scope').value || 'drive';
  $('btn-auth').disabled = true;
  try {
    const res = await api('/api/rclone/auth', { scope: scope });
    toast(res.message, !res.ok);
    if (!res.ok) { $('btn-auth').disabled = false; return; }

    $('auth-box').style.display = 'block';
    $('auth-url-text').textContent = 'Đang khởi tạo link xác thực cục bộ (127.0.0.1:53682)...';

    if (authPollTimer) clearInterval(authPollTimer);
    let tries = 0;
    authPollTimer = setInterval(async () => {
      tries++;
      try {
        const st = await api('/api/rclone/auth-status');
        if (st.authUrl) $('auth-url-text').textContent = st.authUrl;
        if (st.connected && !st.inProgress) {
          clearInterval(authPollTimer); authPollTimer = null;
          $('auth-box').style.display = 'none';
          toast('Đăng nhập Google Drive thành công!');
          await loadStatus(true);
        } else if (!st.inProgress && tries > 4) {
          clearInterval(authPollTimer); authPollTimer = null;
          $('auth-box').style.display = 'none';
          await loadStatus(true);
        } else if (tries > 90) {
          clearInterval(authPollTimer); authPollTimer = null;
        }
      } catch (e) { clearInterval(authPollTimer); authPollTimer = null; }
    }, 2000);
  } catch (e) { toast(e.message, true); }
  $('btn-auth').disabled = false;
}

async function cancelAuth() {
  if (authPollTimer) { clearInterval(authPollTimer); authPollTimer = null; }
  try { await api('/api/rclone/auth-cancel', {}); } catch (e) {}
  $('auth-box').style.display = 'none';
  toast('Đã hủy phiên chờ đăng nhập.');
}

async function copyAuthUrl() {
  const txt = $('auth-url-text').textContent.trim();
  if (!txt.startsWith('http')) return toast('Chưa lấy được link xác thực, vui lòng chờ 2 giây...', true);
  try {
    await navigator.clipboard.writeText(txt);
    toast('Đã copy link đăng nhập! Dán vào Profile Chrome / Tab ẩn danh bạn muốn.');
  } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); document.body.removeChild(ta);
    toast('Đã copy link đăng nhập!');
  }
}

async function logoutDrive() {
  if (!confirm('Bạn muốn đăng xuất tài khoản Google Drive hiện tại để đổi sang Gmail khác?')) return;
  try {
    const res = await api('/api/rclone/logout', {});
    toast(res.message, !res.ok);
    lastDriveConnected = null;
    await loadStatus(true);
  } catch (e) { toast(e.message, true); }
}

async function openFolderPicker(targetInputId) {
  pickerTargetInput = targetInputId;
  pickerCurrentPath = "";
  pickerSelectedSub = "";
  $('picker-modal').classList.add('open');
  await loadPickerDirs("");
}

function closeFolderPicker() {
  $('picker-modal').classList.remove('open');
}

async function loadPickerDirs(path) {
  $('picker-list').innerHTML = '<div style="padding:12px;color:#94a3b8;">⏳ Đang tải danh sách thư mục trên Google Drive...</div>';
  $('picker-path').textContent = path ? ('/' + path) : '/ (Thư mục gốc Google Drive)';
  try {
    const res = await api('/api/rclone/dirs', { path: path });
    if (!res.ok) {
      $('picker-list').innerHTML = `<div style="padding:12px;color:#f87171;">${res.message}</div>`;
      return;
    }
    pickerCurrentPath = res.path || "";
    pickerSelectedSub = "";
    const list = $('picker-list');
    list.innerHTML = '';
    const dirs = res.dirs || [];
    if (dirs.length === 0) {
      list.innerHTML = '<div style="padding:12px;color:#94a3b8;">Thư mục này chưa có thư mục con nào. Bạn có thể tạo thư mục mới ở ô bên dưới hoặc bấm "Chọn thư mục này".</div>';
      return;
    }
    dirs.forEach(name => {
      const div = document.createElement('div');
      div.className = 'dir-item';
      const s1 = document.createElement('span');
      s1.textContent = '📁 ' + name;
      const s2 = document.createElement('small');
      s2.style.color = '#94a3b8';
      s2.textContent = 'Nhấp đúp để mở';
      div.appendChild(s1);
      div.appendChild(s2);
      div.onclick = () => {
        document.querySelectorAll('.dir-item').forEach(el => el.classList.remove('selected'));
        div.classList.add('selected');
        pickerSelectedSub = name;
      };
      div.ondblclick = () => {
        const nextPath = pickerCurrentPath ? (pickerCurrentPath + '/' + name) : name;
        loadPickerDirs(nextPath);
      };
      list.appendChild(div);
    });
  } catch (e) {
    $('picker-list').innerHTML = `<div style="padding:12px;color:#f87171;">${e.message}</div>`;
  }
}

function pickerGoUp() {
  if (!pickerCurrentPath) return;
  const parts = pickerCurrentPath.split('/').filter(Boolean);
  parts.pop();
  loadPickerDirs(parts.join('/'));
}

async function pickerCreateFolder() {
  const newName = $('picker-newname').value.trim().replace(/[\\/:*?"<>|&;`$]/g, '');
  if (!newName) return toast('Nhập tên thư mục mới hợp lệ!', true);
  const fullPath = pickerCurrentPath ? (pickerCurrentPath + '/' + newName) : newName;
  try {
    const res = await api('/api/rclone/mkdir', { path: fullPath });
    toast(res.message, !res.ok);
    if (res.ok) {
      $('picker-newname').value = '';
      await loadPickerDirs(pickerCurrentPath);
    }
  } catch (e) { toast(e.message, true); }
}

function pickerConfirm() {
  const chosen = pickerSelectedSub
    ? (pickerCurrentPath ? (pickerCurrentPath + '/' + pickerSelectedSub) : pickerSelectedSub)
    : pickerCurrentPath;
  if (!chosen) return toast('Hãy chọn hoặc tạo một thư mục con (không lưu trực tiếp ra gốc Drive)!', true);
  if (pickerTargetInput && $(pickerTargetInput)) {
    $(pickerTargetInput).value = chosen;
    $(pickerTargetInput).dataset.edited = '1';
  }
  closeFolderPicker();
  toast('Đã chọn thư mục trên Drive: ' + chosen);
}

async function saveSettings() {
  const retVal = parseInt($('cfg-retention').value, 10);
  try {
    const res = await api('/api/config', {
      RemoteFolder: $('cfg-remotefolder').value.trim(),
      ReceivedFilesPath: $('cfg-recvpath').value.trim(),
      DriveScope: $('cfg-scope').value || 'drive',
      IntervalMinutes: parseInt($('cfg-interval').value, 10) || 30,
      VersionRetentionDays: isNaN(retVal) ? 7 : Math.max(0, retVal),
      SyncReceivedFiles: $('cfg-syncrecv').checked,
      EnableBackupDir: $('cfg-backupdir').checked,
      PermanentDeleteVersions: $('cfg-permdel').checked,
      Excludes: $('cfg-excludes').value
    });
    if (res.ok) $('cfg-remotefolder').dataset.edited = '';
    toast(res.message, !res.ok);
    loadStatus();
  } catch (e) { toast(e.message, true); }
}

async function enableSchedule() {
  await saveSettings();
  try {
    const res = await api('/api/schedule/enable', {});
    toast(res.message, !res.ok);
    loadStatus();
  } catch (e) { toast(e.message, true); }
}

async function disableSchedule() {
  try {
    const res = await api('/api/schedule/disable', {});
    toast(res.message, !res.ok);
    loadStatus();
  } catch (e) { toast(e.message, true); }
}

function startLogPolling() {
  if (logTimer) return;
  logTimer = setInterval(async () => {
    try {
      await loadLogs();
      const d = await api('/api/status');
      if (!d.syncRunning) {
        clearInterval(logTimer); logTimer = null;
        loadStatus(true);
        toast('Tác vụ đã hoàn tất! Kiểm tra nhật ký để xem kết quả.');
      }
    } catch (e) { clearInterval(logTimer); logTimer = null; }
  }, 3000);
}

async function runSyncNow() {
  try {
    const res = await api('/api/sync/now', {});
    toast(res.message, !res.ok);
    loadStatus();
    loadLogs();
    if (res.ok) startLogPolling();
  } catch (e) { toast(e.message, true); }
}

async function checkCloudBackup() {
  const rf = $('rs-remotefolder').value.trim();
  if (!rf) return toast('Nhập tên thư mục trên Google Drive!', true);
  $('btn-checkcloud').disabled = true;
  $('rs-cloud-zalo').textContent = 'Đang quét trên Drive...';
  $('rs-cloud-recv').textContent = 'Đang quét trên Drive...';
  try {
    const res = await api('/api/restore/check', { remoteFolder: rf });
    if (!res.ok) {
      $('rs-cloud-zalo').innerHTML = '<span style="color:#f87171">Lỗi kiểm tra</span>';
      $('rs-cloud-recv').innerHTML = '<span style="color:#f87171">Lỗi kiểm tra</span>';
      toast(res.message, true);
    } else {
      $('rs-cloud-zalo').innerHTML = res.zalo.exists
        ? `<span style="color:#4ade80">✔ Sẵn sàng (${res.zalo.sizeMB} MB • ${res.zalo.count} file)</span>`
        : `<span style="color:#f87171">✖ Không tìm thấy /ZaloPC</span>`;
      $('rs-cloud-recv').innerHTML = res.recv.exists
        ? `<span style="color:#4ade80">✔ Sẵn sàng (${res.recv.sizeMB} MB • ${res.recv.count} file)</span>`
        : `<span style="color:#94a3b8">Chưa có /Zalo_Received_Files</span>`;
      toast('Đã hoàn tất kiểm tra dữ liệu trên Google Drive!');
    }
  } catch (e) { toast(e.message, true); }
  $('btn-checkcloud').disabled = false;
}

async function startRestore() {
  const mode = $('rs-mode').value;
  const rf = $('rs-remotefolder').value.trim();
  const drive = $('rs-drive').value;
  const folder = $('rs-folder').value.trim();
  const withRecv = $('rs-withrecv').checked;

  if (!rf) return toast('Nhập tên thư mục sao lưu trên Google Drive!', true);
  if (mode === 'junction' && (!drive || !folder)) return toast('Chọn ổ đĩa NTFS và tên thư mục đích!', true);

  const targetDesc = mode === 'junction' ? `${drive}\\${folder} (tự gắn Junction)` : 'thư mục mặc định %LOCALAPPDATA%\\ZaloPC';
  if (!confirm(`Tool sẽ TẮT ZALO và kéo toàn bộ dữ liệu từ Drive (${rf}) về ${targetDesc}.\nDữ liệu ZaloPC hiện có trên máy (nếu có) sẽ được đổi tên dự phòng an toàn. Bắt đầu ngay?`)) return;

  try {
    const res = await api('/api/restore/start', {
      mode: mode,
      remoteFolder: rf,
      targetDrive: drive,
      folderName: folder,
      restoreReceived: withRecv
    });
    toast(res.message, !res.ok);
    loadStatus();
    loadLogs();
    if (res.ok) startLogPolling();
  } catch (e) { toast(e.message, true); }
}

async function loadLogs() {
  try {
    const res = await api('/api/logs');
    const txt = res.logs || '(Chưa có nhật ký)';
    ['log-view', 'rs-log-view'].forEach(id => {
      const box = $(id);
      if (box) {
        box.textContent = txt;
        box.scrollTop = box.scrollHeight;
      }
    });
  } catch (e) {}
}

async function clearLogs() {
  try {
    await api('/api/logs/clear', {});
    loadLogs();
    toast('Đã xóa nhật ký.');
  } catch (e) { toast(e.message, true); }
}

async function shutdownApp() {
  try { await api('/api/shutdown', {}); } catch (e) {}
  document.body.innerHTML = '<div style="text-align:center;margin-top:80px;font-family:sans-serif;color:#94a3b8"><h2>Đã đóng máy chủ cục bộ ZaloSync Pro (v1.4 Hardened).</h2><p>Lịch đồng bộ VSS 30 phút (nếu đã bật) vẫn tiếp tục chạy ngầm qua Task Scheduler.</p></div>';
}

toggleRestoreMode();
loadStatus(true);
</script>
</body>
</html>
'@

$HtmlUI = $HtmlUI.Replace("__SESSION_TOKEN__", $SessionToken).Replace("__IDLE_MINS__", [string]$IdleTimeoutMinutes)

# ==============================================================================
# 6. MÁY CHỦ HTTP CỤC BỘ (HARDENED: CSRF + HOST/ORIGIN + IDLE AUTO-SHUTDOWN)
# ==============================================================================
function Send-Response($Context, $Content, $ContentType = "application/json; charset=utf-8", $StatusCode = 200) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Content)
    $Context.Response.StatusCode = $StatusCode
    $Context.Response.ContentType = $ContentType
    $Context.Response.Headers.Add("X-Content-Type-Options", "nosniff")
    $Context.Response.Headers.Add("X-Frame-Options", "DENY")
    $Context.Response.Headers.Add("Cache-Control", "no-store")
    $Context.Response.ContentLength64 = $bytes.Length
    $Context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Context.Response.OutputStream.Close()
}

function Read-JsonBody($Request) {
    $reader = New-Object System.IO.StreamReader($Request.InputStream, [System.Text.Encoding]::UTF8)
    $raw = $reader.ReadToEnd()
    $reader.Close()
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    return ($raw | ConvertFrom-Json)
}

function Test-RequestAuthorized($Request, $Path) {
    # 1. Chống DNS Rebinding: chỉ chấp nhận Host localhost/127.0.0.1 đúng cổng
    $hostHdr = $Request.Headers["Host"]
    if ($hostHdr -and ($hostHdr -ne "localhost:$Port") -and ($hostHdr -ne "127.0.0.1:$Port")) {
        return $false
    }
    if ($Path -eq "/") { return $true }

    # 2. Kiểm tra Origin nếu có (chống cross-site request từ tab độc hại)
    $origin = $Request.Headers["Origin"]
    if ($origin -and ($origin -ne "http://localhost:$Port") -and ($origin -ne "http://127.0.0.1:$Port")) {
        return $false
    }

    # 3. Bắt buộc CSRF Session Token khớp chính xác cho mọi đường dẫn /api/*
    $tok = $Request.Headers["X-ZaloSync-Token"]
    if ([string]::IsNullOrEmpty($tok) -or ($tok -cne $SessionToken)) {
        return $false
    }
    return $true
}

$listener = New-Object System.Net.HttpListener
$url = "http://localhost:$Port/"
$listener.Prefixes.Add($url)
$listener.Start()

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  ZaloSync Pro AIO v1.4 Hardened dang chay tai: $url" -ForegroundColor Green
Write-Host "  Bao mat: CSRF Token 256-bit | Khoa NTFS icacls | Auto-Idle ${IdleTimeoutMinutes}p" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Cyan

Start-Process $url

$running = $true
$lastActivity = Get-Date
$pendingTask = $listener.GetContextAsync()

while ($running -and $listener.IsListening) {
    # Chờ request theo chu kỳ 5 giây để kiểm tra nhàn rỗi (không block vĩnh viễn)
    if (-not $pendingTask.Wait(5000)) {
        $idleMins = ((Get-Date) - $lastActivity).TotalMinutes
        $authBusy = (Get-AuthState).inProgress
        if (($idleMins -ge $IdleTimeoutMinutes) -and (-not (Get-SyncRunning)) -and (-not $authBusy)) {
            Write-Host "[!] Khong co thao tac trong $IdleTimeoutMinutes phut. Tu dong dong may chu cuc bo de bao mat." -ForegroundColor Yellow
            $running = $false
        }
        continue
    }

    $ctx = $null
    try {
        $ctx = $pendingTask.GetAwaiter().GetResult()
        $pendingTask = $listener.GetContextAsync()
        $lastActivity = Get-Date

        $req = $ctx.Request
        $path = $req.Url.AbsolutePath

        if (-not (Test-RequestAuthorized $req $path)) {
            Send-Response $ctx '{"ok":false,"message":"Yêu cầu bị từ chối bởi lớp bảo vệ CSRF/Origin."}' "application/json; charset=utf-8" 403
            continue
        }

        switch ($path) {
            "/" {
                Send-Response $ctx $HtmlUI "text/html; charset=utf-8"
            }

            "/api/status" {
                $cfg = Get-AppConfig
                $exists = Test-Path -LiteralPath $cfg.ZaloPCPath
                $real = Resolve-RealPath $cfg.ZaloPCPath
                $res = [PSCustomObject]@{
                    config          = $cfg
                    zaloExists      = $exists
                    realPath        = $real
                    isJunction      = (Test-IsJunction $cfg.ZaloPCPath)
                    zaloSizeMB      = (Get-FolderSizeMB $real)
                    drives          = @(Get-NtfsDrives)
                    rcloneInstalled = (Test-Path $RcloneExe)
                    driveConnected  = (Get-RcloneRemoteConnected $cfg.RemoteName)
                    task            = (Get-TaskStatus)
                    syncRunning     = (Get-SyncRunning)
                    excludes        = (Get-Content -LiteralPath $ExcludePath -Raw -Encoding UTF8)
                }
                Send-Response $ctx ($res | ConvertTo-Json -Depth 6)
            }

            "/api/move" {
                $body = Read-JsonBody $req
                if (-not $body -or -not (Test-SafeDriveLetter $body.targetDrive) -or -not (Test-SafeFolderName $body.folderName)) {
                    Send-Response $ctx (@{ ok = $false; message = "Ổ đĩa đích hoặc tên thư mục không hợp lệ (chỉ dùng chữ, số, _, -, .)." } | ConvertTo-Json)
                    continue
                }

                $cfg = Get-AppConfig
                $src = $cfg.ZaloPCPath
                $dest = Join-Path ($body.targetDrive + "\") $body.folderName

                if (-not (Test-Path -LiteralPath $src)) {
                    Send-Response $ctx (@{ ok = $false; message = "Không tìm thấy thư mục nguồn $src" } | ConvertTo-Json)
                    continue
                }
                $currentReal = Resolve-RealPath $src
                if ($currentReal.TrimEnd('\') -ieq $dest.TrimEnd('\')) {
                    Send-Response $ctx (@{ ok = $false; message = "ZaloPC đã đang nằm tại $dest rồi!" } | ConvertTo-Json)
                    continue
                }
                if (Test-IsJunction $src) {
                    Send-Response $ctx (@{ ok = $false; message = "ZaloPC đã là Junction trỏ tới $currentReal. Hãy gỡ liên kết cũ trước nếu muốn đổi ổ khác." } | ConvertTo-Json)
                    continue
                }

                $needMB = (Get-FolderSizeMB $src) + 500
                $driveObj = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='$($body.targetDrive)'"
                if (-not $driveObj -or $driveObj.FileSystem -ne "NTFS") {
                    Send-Response $ctx (@{ ok = $false; message = "Ổ đĩa đích không phải định dạng NTFS!" } | ConvertTo-Json)
                    continue
                }
                if (($driveObj.FreeSpace / 1MB) -lt $needMB) {
                    Send-Response $ctx (@{ ok = $false; message = "Ổ đĩa đích không đủ dung lượng trống (cần tối thiểu $([math]::Round($needMB)) MB)." } | ConvertTo-Json)
                    continue
                }

                Get-Process -Name "Zalo*" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 2

                if (-not (Test-Path -LiteralPath $dest)) { New-Item -ItemType Directory -Path $dest -Force | Out-Null }
                $robo = Start-Process -FilePath "robocopy.exe" -ArgumentList @($src, $dest, "/E", "/COPY:DAT", "/R:2", "/W:2", "/NP", "/NFL", "/NDL") -Wait -PassThru -WindowStyle Hidden
                if ($robo.ExitCode -ge 8) {
                    Send-Response $ctx (@{ ok = $false; message = "Robocopy gặp lỗi nghiêm trọng (Mã: $($robo.ExitCode)). Dữ liệu gốc vẫn nguyên vẹn." } | ConvertTo-Json)
                    continue
                }

                $bakPath = "${src}_bak_" + (Get-Date -Format "yyyyMMdd_HHmmss")
                try {
                    Rename-Item -LiteralPath $src -NewName (Split-Path $bakPath -Leaf) -ErrorAction Stop
                    New-JunctionSafe $src $dest
                    if (-not (Test-IsJunction $src)) {
                        throw "Xác minh NTFS Junction thất bại."
                    }
                    Send-Response $ctx (@{ ok = $true; message = "Thành công! Đã dời ZaloPC sang $dest và tạo Junction an toàn. Bản dự phòng gốc giữ tại: $bakPath" } | ConvertTo-Json)
                } catch {
                    if ((Test-Path -LiteralPath $bakPath) -and -not (Test-Path -LiteralPath $src)) {
                        Rename-Item -LiteralPath $bakPath -NewName (Split-Path $src -Leaf) -ErrorAction SilentlyContinue
                    }
                    Send-Response $ctx (@{ ok = $false; message = "Lỗi khi tạo Junction (đã tự khôi phục thư mục gốc): $($_.Exception.Message)" } | ConvertTo-Json)
                }
            }

            "/api/rclone/install" {
                try {
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                    $zipPath = Join-Path $AppDir "rclone.zip"
                    $extDir  = Join-Path $AppDir "rclone_tmp"
                    Invoke-WebRequest -Uri "https://downloads.rclone.org/rclone-current-windows-amd64.zip" -OutFile $zipPath -UseBasicParsing
                    if (Test-Path $extDir) { Remove-Item $extDir -Recurse -Force }
                    Expand-Archive -Path $zipPath -DestinationPath $extDir -Force
                    $found = Get-ChildItem -Path $extDir -Filter "rclone.exe" -Recurse | Select-Object -First 1
                    if (-not $found) { throw "Không tìm thấy rclone.exe trong gói tải về." }
                    Copy-Item -LiteralPath $found.FullName -Destination $RcloneExe -Force
                    Remove-Item $zipPath -Force -ErrorAction SilentlyContinue
                    Remove-Item $extDir -Recurse -Force -ErrorAction SilentlyContinue
                    Protect-AppDirectory $AppDir
                    Send-Response $ctx (@{ ok = $true; message = "Đã cài đặt rclone.exe Portable thành công!" } | ConvertTo-Json)
                } catch {
                    Send-Response $ctx (@{ ok = $false; message = "Lỗi tải rclone: $($_.Exception.Message)" } | ConvertTo-Json)
                }
            }

            "/api/rclone/account" {
                $cfg = Get-AppConfig
                $acct = Get-DriveAccountInfo $cfg.RemoteName
                Send-Response $ctx ($acct | ConvertTo-Json -Depth 4)
            }

            "/api/rclone/auth" {
                if (-not (Test-Path $RcloneExe)) {
                    Send-Response $ctx (@{ ok = $false; message = "Hãy bấm tải rclone.exe trước!" } | ConvertTo-Json)
                    continue
                }
                $body = Read-JsonBody $req
                $cfg = Get-AppConfig
                $scope = if ($body -and $body.scope -eq "drive.file") { "drive.file" } else { "drive" }
                $cfg.DriveScope = $scope
                Save-AppConfig $cfg

                Stop-PendingAuthProcess
                Remove-Item -LiteralPath $AuthOutLog -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $AuthErrLog -Force -ErrorAction SilentlyContinue

                $p = Start-Process -FilePath $RcloneExe `
                    -ArgumentList @("config", "create", $cfg.RemoteName, "drive", "scope", $scope, "--config", $RcloneConf) `
                    -RedirectStandardOutput $AuthOutLog `
                    -RedirectStandardError $AuthErrLog `
                    -WindowStyle Hidden `
                    -PassThru
                $script:AuthProcId = $p.Id

                Send-Response $ctx (@{ ok = $true; message = "Đang mở trang đăng nhập Google! Bạn cũng có thể copy link bên dưới để dán vào Profile Chrome khác." } | ConvertTo-Json)
            }

            "/api/rclone/auth-status" {
                $cfg = Get-AppConfig
                $st = Get-AuthState
                $connected = Get-RcloneRemoteConnected $cfg.RemoteName
                if ($connected -and (-not $st.inProgress)) {
                    Protect-AppDirectory $AppDir
                }
                $res = [PSCustomObject]@{
                    inProgress = $st.inProgress
                    authUrl    = $st.authUrl
                    connected  = $connected
                }
                Send-Response $ctx ($res | ConvertTo-Json)
            }

            "/api/rclone/auth-cancel" {
                Stop-PendingAuthProcess
                Send-Response $ctx (@{ ok = $true; message = "Đã hủy phiên đăng nhập đang chờ." } | ConvertTo-Json)
            }

            "/api/rclone/logout" {
                if (Get-SyncRunning) {
                    Send-Response $ctx (@{ ok = $false; message = "Đang có tác vụ đồng bộ/khôi phục chạy, vui lòng chờ hoàn tất trước khi đăng xuất!" } | ConvertTo-Json)
                    continue
                }
                Stop-PendingAuthProcess
                $cfg = Get-AppConfig
                if ((Test-Path $RcloneExe) -and (Test-Path $RcloneConf)) {
                    $prev = $ErrorActionPreference
                    $ErrorActionPreference = "Continue"
                    & $RcloneExe config delete "$($cfg.RemoteName)" --config $RcloneConf 2>$null | Out-Null
                    $ErrorActionPreference = $prev
                }
                if (Test-Path $RcloneConf) {
                    Remove-Item -LiteralPath $RcloneConf -Force -ErrorAction SilentlyContinue
                }
                Send-Response $ctx (@{ ok = $true; message = "Đã đăng xuất tài khoản Google Drive. Bạn có thể đăng nhập Gmail mới ngay!" } | ConvertTo-Json)
            }

            "/api/rclone/dirs" {
                $body = Read-JsonBody $req
                $cfg = Get-AppConfig
                if (-not (Get-RcloneRemoteConnected $cfg.RemoteName)) {
                    Send-Response $ctx (@{ ok = $false; message = "Bạn cần đăng nhập Google Drive trước khi duyệt thư mục!" } | ConvertTo-Json)
                    continue
                }
                $sub = if ($body -and $body.path) { ($body.path -as [string]).Trim().Trim('/') } else { "" }
                if ($sub -and -not (Test-SafeRemotePath $sub)) {
                    Send-Response $ctx (@{ ok = $false; message = "Đường dẫn thư mục Drive chứa ký tự không hợp lệ!" } | ConvertTo-Json)
                    continue
                }
                $remotePath = if ($sub) { "$($cfg.RemoteName):$sub" } else { "$($cfg.RemoteName):" }
                $prev = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                $raw = & $RcloneExe lsf $remotePath --dirs-only --config $RcloneConf 2>$null
                $code = $LASTEXITCODE
                $ErrorActionPreference = $prev
                if ($code -ne 0) {
                    Send-Response $ctx (@{ ok = $false; message = "Không đọc được danh sách thư mục trên Google Drive (Mã lỗi: $code)." } | ConvertTo-Json)
                    continue
                }
                $dirs = @()
                if ($raw) {
                    foreach ($line in $raw) {
                        $nm = ($line -as [string]).Trim().TrimEnd('/')
                        if ($nm) { $dirs += $nm }
                    }
                }
                Send-Response $ctx (@{ ok = $true; path = $sub; dirs = @($dirs) } | ConvertTo-Json -Depth 4)
            }

            "/api/rclone/mkdir" {
                $body = Read-JsonBody $req
                $cfg = Get-AppConfig
                if (-not (Get-RcloneRemoteConnected $cfg.RemoteName)) {
                    Send-Response $ctx (@{ ok = $false; message = "Chưa đăng nhập Google Drive!" } | ConvertTo-Json)
                    continue
                }
                $sub = if ($body -and $body.path) { ($body.path -as [string]).Trim().Trim('/') } else { "" }
                if (-not (Test-SafeRemotePath $sub)) {
                    Send-Response $ctx (@{ ok = $false; message = "Tên thư mục không hợp lệ!" } | ConvertTo-Json)
                    continue
                }
                $prev = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                & $RcloneExe mkdir "$($cfg.RemoteName):$sub" --config $RcloneConf 2>$null
                $code = $LASTEXITCODE
                $ErrorActionPreference = $prev
                if ($code -eq 0) {
                    Send-Response $ctx (@{ ok = $true; message = "Đã tạo thư mục '$sub' trên Google Drive!" } | ConvertTo-Json)
                } else {
                    Send-Response $ctx (@{ ok = $false; message = "Không tạo được thư mục (Mã lỗi: $code)." } | ConvertTo-Json)
                }
            }

            "/api/config" {
                $body = Read-JsonBody $req
                $cfg = Get-AppConfig
                if ($body.RemoteFolder) {
                    if (-not (Test-SafeRemotePath $body.RemoteFolder)) {
                        Send-Response $ctx (@{ ok = $false; message = "Tên thư mục trên Google Drive chứa ký tự không an toàn!" } | ConvertTo-Json)
                        continue
                    }
                    $cfg.RemoteFolder = ($body.RemoteFolder -as [string]).Trim().Trim('/')
                }
                if ($body.ReceivedFilesPath) {
                    if (-not (Test-SafeLocalPath $body.ReceivedFilesPath)) {
                        Send-Response $ctx (@{ ok = $false; message = "Đường dẫn Zalo Received Files không hợp lệ!" } | ConvertTo-Json)
                        continue
                    }
                    $cfg.ReceivedFilesPath = ($body.ReceivedFilesPath -as [string]).Trim()
                }
                if ($body.DriveScope) {
                    $cfg.DriveScope = if ($body.DriveScope -eq "drive.file") { "drive.file" } else { "drive" }
                }
                if ($body.IntervalMinutes)   { $cfg.IntervalMinutes = [math]::Max(10, [math]::Min(1440, [int]$body.IntervalMinutes)) }
                if ($null -ne $body.VersionRetentionDays) {
                    $cfg.VersionRetentionDays = [math]::Max(0, [math]::Min(365, [int]$body.VersionRetentionDays))
                }
                $cfg.SyncReceivedFiles       = [bool]$body.SyncReceivedFiles
                $cfg.EnableBackupDir         = [bool]$body.EnableBackupDir
                $cfg.PermanentDeleteVersions = [bool]$body.PermanentDeleteVersions
                Save-AppConfig $cfg
                if ($null -ne $body.Excludes) {
                    [System.IO.File]::WriteAllText($ExcludePath, $body.Excludes, [System.Text.UTF8Encoding]::new($false))
                }
                Write-VssWorkerScript
                Send-Response $ctx (@{ ok = $true; message = "Đã lưu cấu hình, lịch dọn _Versions ($($cfg.VersionRetentionDays) ngày) và bộ lọc cache!" } | ConvertTo-Json)
            }

            "/api/schedule/enable" {
                $cfg = Get-AppConfig
                if (-not (Get-RcloneRemoteConnected $cfg.RemoteName)) {
                    Send-Response $ctx (@{ ok = $false; message = "Bạn cần tải rclone và đăng nhập Google Drive ở Tab 2 trước khi bật lịch!" } | ConvertTo-Json)
                    continue
                }
                Write-VssWorkerScript
                Protect-AppDirectory $AppDir
                $mins = [math]::Max(10, [int]$cfg.IntervalMinutes)
                $tr = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$WorkerScript`""
                $prev = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                $out = & schtasks.exe /Create /TN $TaskName /TR $tr /SC MINUTE /MO $mins /RU "SYSTEM" /RL HIGHEST /F 2>&1
                $code = $LASTEXITCODE
                $ErrorActionPreference = $prev
                if ($code -eq 0) {
                    Send-Response $ctx (@{ ok = $true; message = "Đã bật lịch đồng bộ VSS mỗi $mins phút (tự dọn _Versions sau $($cfg.VersionRetentionDays) ngày)!" } | ConvertTo-Json)
                } else {
                    Send-Response $ctx (@{ ok = $false; message = "Lỗi tạo Task Scheduler: $out" } | ConvertTo-Json)
                }
            }

            "/api/schedule/disable" {
                $prev = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                & schtasks.exe /Delete /TN $TaskName /F 2>$null | Out-Null
                $ErrorActionPreference = $prev
                Send-Response $ctx (@{ ok = $true; message = "Đã gỡ lịch chạy ngầm khỏi Task Scheduler." } | ConvertTo-Json)
            }

            "/api/sync/now" {
                $cfg = Get-AppConfig
                if (-not (Get-RcloneRemoteConnected $cfg.RemoteName)) {
                    Send-Response $ctx (@{ ok = $false; message = "Chưa kết nối Google Drive!" } | ConvertTo-Json)
                    continue
                }
                if (Get-SyncRunning) {
                    Send-Response $ctx (@{ ok = $false; message = "Một phiên đồng bộ/khôi phục khác đang chạy!" } | ConvertTo-Json)
                    continue
                }
                Write-VssWorkerScript
                Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", $WorkerScript)
                Send-Response $ctx (@{ ok = $true; message = "Đã kích hoạt chụp VSS, đồng bộ và quét dọn _Versions cũ!" } | ConvertTo-Json)
            }

            "/api/restore/check" {
                $body = Read-JsonBody $req
                $cfg = Get-AppConfig
                if (-not (Get-RcloneRemoteConnected $cfg.RemoteName)) {
                    Send-Response $ctx (@{ ok = $false; message = "Chưa đăng nhập Google Drive ở Tab 2!" } | ConvertTo-Json)
                    continue
                }
                $rf = if ($body -and $body.remoteFolder) { ($body.remoteFolder -as [string]).Trim().Trim('/') } else { $cfg.RemoteFolder }
                if (-not (Test-SafeRemotePath $rf)) {
                    Send-Response $ctx (@{ ok = $false; message = "Tên thư mục Drive không hợp lệ!" } | ConvertTo-Json)
                    continue
                }
                $zaloInfo = Get-RemoteFolderSize "$($cfg.RemoteName):$rf/ZaloPC"
                $recvInfo = Get-RemoteFolderSize "$($cfg.RemoteName):$rf/Zalo_Received_Files"
                Send-Response $ctx (@{ ok = $true; zalo = $zaloInfo; recv = $recvInfo } | ConvertTo-Json -Depth 4)
            }

            "/api/restore/start" {
                $body = Read-JsonBody $req
                $cfg = Get-AppConfig
                if (-not (Get-RcloneRemoteConnected $cfg.RemoteName)) {
                    Send-Response $ctx (@{ ok = $false; message = "Chưa kết nối Google Drive ở Tab 2!" } | ConvertTo-Json)
                    continue
                }
                if (Get-SyncRunning) {
                    Send-Response $ctx (@{ ok = $false; message = "Đang có tác vụ rclone khác hoạt động, hãy chờ hoàn tất!" } | ConvertTo-Json)
                    continue
                }

                $mode = if ($body -and $body.mode -eq "default") { "default" } else { "junction" }
                $rf   = if ($body -and $body.remoteFolder) { ($body.remoteFolder -as [string]).Trim().Trim('/') } else { $cfg.RemoteFolder }
                if (-not (Test-SafeRemotePath $rf)) {
                    Send-Response $ctx (@{ ok = $false; message = "Tên thư mục sao lưu trên Google Drive không hợp lệ!" } | ConvertTo-Json)
                    continue
                }

                $zaloCheck = Get-RemoteFolderSize "$($cfg.RemoteName):$rf/ZaloPC"
                if (-not $zaloCheck.exists) {
                    Send-Response $ctx (@{ ok = $false; message = "Không tìm thấy thư mục '$rf/ZaloPC' trên Google Drive!" } | ConvertTo-Json)
                    continue
                }

                if ($mode -eq "junction") {
                    if (-not (Test-SafeDriveLetter $body.targetDrive) -or -not (Test-SafeFolderName $body.folderName)) {
                        Send-Response $ctx (@{ ok = $false; message = "Ổ đĩa đích hoặc tên thư mục đích không hợp lệ!" } | ConvertTo-Json)
                        continue
                    }
                    $driveObj = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='$($body.targetDrive)'"
                    if (-not $driveObj -or $driveObj.FileSystem -ne "NTFS") {
                        Send-Response $ctx (@{ ok = $false; message = "Ổ đĩa đích phải là phân vùng NTFS!" } | ConvertTo-Json)
                        continue
                    }
                    if (($driveObj.FreeSpace / 1MB) -lt ($zaloCheck.sizeMB + 500)) {
                        Send-Response $ctx (@{ ok = $false; message = "Ổ $($body.targetDrive) không đủ dung lượng trống (cần tối thiểu $([math]::Round($zaloCheck.sizeMB + 500)) MB)." } | ConvertTo-Json)
                        continue
                    }
                }

                $jobObj = [PSCustomObject]@{
                    Mode              = $mode
                    RemoteName        = $cfg.RemoteName
                    RemoteFolder      = $rf
                    TargetDrive       = $body.targetDrive
                    FolderName        = $body.folderName
                    ZaloPCPath        = $cfg.ZaloPCPath
                    ReceivedFilesPath = $cfg.ReceivedFilesPath
                    RestoreReceived   = [bool]$body.restoreReceived
                }
                [System.IO.File]::WriteAllText($RestoreJob, ($jobObj | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))
                Write-RestoreWorkerScript

                Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", $RestoreScript)
                Send-Response $ctx (@{ ok = $true; message = "Đã bắt đầu kéo dữ liệu từ Google Drive! Theo dõi tiến độ trực tiếp bên dưới." } | ConvertTo-Json)
            }

            "/api/logs" {
                $txt = if (Test-Path $LogFile) { (Get-Content -LiteralPath $LogFile -Tail 120 -Encoding UTF8) -join "`n" } else { "" }
                Send-Response $ctx (@{ logs = $txt } | ConvertTo-Json)
            }

            "/api/logs/clear" {
                if (Test-Path $LogFile) { Clear-Content -LiteralPath $LogFile }
                Send-Response $ctx (@{ ok = $true } | ConvertTo-Json)
            }

            "/api/shutdown" {
                Stop-PendingAuthProcess
                Send-Response $ctx (@{ ok = $true } | ConvertTo-Json)
                $running = $false
            }

            default {
                Send-Response $ctx '{"error":"Not Found"}' "application/json" 404
            }
        }
    } catch {
        if ($running -and $ctx) {
            try { Send-Response $ctx (@{ ok = $false; message = $_.Exception.Message } | ConvertTo-Json) "application/json; charset=utf-8" 500 } catch {}
        }
    }
}

Stop-PendingAuthProcess
$listener.Stop()
$listener.Close()
