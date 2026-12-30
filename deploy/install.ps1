<#
.SYNOPSIS
    Nexxara Interactive Installation Wizard & CLI Installer for Windows (PowerShell 5.1+ / 7+).

.DESCRIPTION
    Supports a guided 5-step installation wizard (auto-enabled when run interactively with no flags,
    or explicitly via -Wizard) as well as fully unattended CI/script mode (-Yes / explicit flags).
    Verifies SHA256SUMS, updates PATH, and optionally registers Nexxara as a Windows Service.

.EXAMPLE
    .\install.ps1

.EXAMPLE
    .\install.ps1 -Profile full -Version v1.0.0 -Service -Yes

.EXAMPLE
    .\install.ps1 -Profile seed -Local .\bin\nexxara-seed.exe -Service -Yes
#>
[CmdletBinding()]
param(
    [Alias("Profile")]
    [ValidateSet("full", "seed", "core")]
    [string]$BuildProfile = "full",
    [string]$Version = "latest",
    [string]$Repo = "peakedshout/Nexxara-core",
    [string]$Mirror = "",
    [string]$Local = "",
    [string]$InstallDir = "",
    [string]$ConfigDir = "",
    [string]$Name = "nexxara",
    [string]$Preset = "none",
    [string]$ApiListen = "127.0.0.1:5202",
    [ValidateSet("", "en", "zh")]
    [string]$Lang = "",
    [switch]$Wizard,
    [switch]$Yes,
    [switch]$Service,
    [switch]$NoCompletion,
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$DryRun,
    [switch]$InsecureSkipChecksum
)

$ErrorActionPreference = "Stop"

function Resolve-UiLang {
    if ($Lang) { return $Lang }
    if ($env:NEXXARA_LANG -and $env:NEXXARA_LANG.ToLowerInvariant().StartsWith("zh")) { return "zh" }
    if ([System.Globalization.CultureInfo]::CurrentUICulture.Name.ToLowerInvariant().StartsWith("zh")) { return "zh" }
    return "en"
}
$UiLang = Resolve-UiLang

function T([string]$En, [string]$Zh) {
    if ($UiLang -eq "zh") { return $Zh }
    return $En
}

function Write-Log([string]$Msg) {
    Write-Host "[nexxara-install] $Msg" -ForegroundColor Cyan
}

function Write-Ok([string]$Msg) {
    Write-Host "[nexxara-install] OK: $Msg" -ForegroundColor Green
}

function Write-Step([int]$Num, [int]$Total, [string]$Title) {
    Write-Host ""
    Write-Host "[$Num/$Total] $Title" -ForegroundColor Cyan
    Write-Host ("-" * 50) -ForegroundColor DarkGray
}

function Read-Prompt([string]$Label, [string]$Default = "") {
    $prompt = if ($Default) { "  $Label [$Default]" } else { "  $Label" }
    $ans = Read-Host -Prompt $prompt
    if ([string]::IsNullOrWhiteSpace($ans)) { return $Default }
    return $ans.Trim()
}

function Read-YesNo([string]$Label, [bool]$Default = $true) {
    $hint = if ($Default) { "Y/n" } else { "y/N" }
    while ($true) {
        $ans = Read-Host -Prompt "  $Label [$hint]"
        if ([string]::IsNullOrWhiteSpace($ans)) { return $Default }
        switch ($ans.Trim().ToLowerInvariant()) {
            "y"   { return $true }
            "yes" { return $true }
            "n"   { return $false }
            "no"  { return $false }
            default { Write-Host (T "  Please enter y or n." "  请输入 y 或 n。") -ForegroundColor Yellow }
        }
    }
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$IsAdmin = Test-IsAdmin

# Auto-enter wizard if -Wizard is specified OR no explicit deployment action flags were bound on an interactive host.
# Passing only -Local / -Profile / -Lang still enters the wizard with those values pre-filled.
$ExplicitKeys = @("Version", "Repo", "Mirror", "InstallDir", "ConfigDir", "Name", "Preset", "ApiListen", "Service", "Uninstall", "Purge", "InsecureSkipChecksum")
$HasExplicit = $false
foreach ($k in $ExplicitKeys) {
    if ($PSBoundParameters.ContainsKey($k)) { $HasExplicit = $true; break }
}
$ShouldWizard = $Wizard -or ((-not $Yes) -and (-not $HasExplicit) -and [Environment]::UserInteractive)

$ExplicitProfile = $PSBoundParameters.ContainsKey("BuildProfile")
$LocalVersionLine = ""

function Invoke-ProbeVersion([string]$BinaryPath) {
    $Resolved = (Resolve-Path -LiteralPath $BinaryPath).Path
    return (& $Resolved --version 2>&1 | Out-String).Trim()
}

function Apply-ProbedVersion([string]$ProbeOut, [string]$SourceLabel) {
    $script:LocalVersionLine = ($ProbeOut -split "`r?`n")[0]
    if ($ProbeOut -match 'profile=([a-z][a-z0-9_-]*)') {
        $DetectedProf = $Matches[1]
        if ($DetectedProf -in @("full", "seed", "core")) {
            if (-not $script:ExplicitProfile) { $script:BuildProfile = $DetectedProf }
            elseif ($script:BuildProfile -ne $DetectedProf) {
                Write-Warning (T "Binary reports profile=$DetectedProf, but -Profile $($script:BuildProfile) was explicitly specified" "二进制自报 profile=$DetectedProf，但命令行显式指定了 -Profile $($script:BuildProfile)")
            }
        } elseif ($DetectedProf -eq "custom" -and (-not $script:ExplicitProfile)) {
            $script:BuildProfile = "full"
        }
    } elseif ($ProbeOut -notmatch 'version') {
        throw (T "Binary failed --version self-check: $SourceLabel" "二进制自检（--version）失败：$SourceLabel")
    }
}

function Invoke-ProbeLocalArtifact([string]$ArtifactPath) {
    if (-not (Test-Path $ArtifactPath)) { throw (T "Local artifact not found: $ArtifactPath" "本地文件不存在：$ArtifactPath") }
    $ProbeOut = ""
    if ($ArtifactPath.EndsWith(".zip", [System.StringComparison]::OrdinalIgnoreCase)) {
        $ProbeDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nexxara-probe-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $ProbeDir | Out-Null
        try {
            Expand-Archive -Path $ArtifactPath -DestinationPath $ProbeDir -Force
            $Cand = Get-ChildItem -Path $ProbeDir -Recurse -Filter "*.exe" | Select-Object -First 1
            if ($Cand) { $ProbeOut = Invoke-ProbeVersion $Cand.FullName }
        } finally {
            Remove-Item -Recurse -Force $ProbeDir -ErrorAction SilentlyContinue
        }
    } else {
        $ProbeOut = Invoke-ProbeVersion $ArtifactPath
    }
    Apply-ProbedVersion $ProbeOut $ArtifactPath
}

if ($ShouldWizard) {
    if (-not $Lang) {
        $langDef = if ($UiLang -eq "zh") { "1" } else { "2" }
        Write-Host ""
        Write-Host "Language / 选择语言:  1) 中文  2) English" -ForegroundColor Cyan
        $langChoice = Read-Prompt "Select / 请选择 [1-2]" $langDef
        $UiLang = switch ($langChoice.ToLowerInvariant()) {
            "1"       { "zh" }
            "zh"      { "zh" }
            "cn"      { "zh" }
            "chinese" { "zh" }
            default   { "en" }
        }
    }

    Write-Host ""
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host ("  Nexxara " + (T "Installation Wizard (Windows)" "安装向导 (Windows)")) -ForegroundColor White
    Write-Host ("  " + (T "Press Enter to accept [default] values at any step." "每一步直接按回车即可采用 [默认值]，随时可 Ctrl+C 退出。")) -ForegroundColor DarkGray
    Write-Host "==================================================" -ForegroundColor Cyan

    $LocalDirect = [bool]$Local
    if ($LocalDirect) {
        Invoke-ProbeLocalArtifact $Local
        $Uninstall = $false
    } else {
        # Step 1
        Write-Host ""
        Write-Host ("[1] " + (T "Choose Action" "选择操作")) -ForegroundColor Cyan
        Write-Host ("-" * 50) -ForegroundColor DarkGray
        Write-Host ("  1) " + (T "Install / Upgrade Nexxara (default)" "安装 / 升级 Nexxara（默认）"))
        Write-Host ("  2) " + (T "Uninstall Nexxara" "卸载已安装的 Nexxara"))
        if ((Read-Prompt (T "Select option [1-2]" "请选择 [1-2]") "1") -eq "2") {
            $Uninstall = $true
        }
    }

    $DefaultInstall = if ($IsAdmin) { Join-Path $env:ProgramFiles "Nexxara" } else { Join-Path $env:LOCALAPPDATA "Nexxara" }
    $BaseData = if ($env:ProgramData) { $env:ProgramData } else { "C:\ProgramData" }
    $DefaultConfig = Join-Path $BaseData "Nexxara"

    if ($Uninstall) {
        Write-Step 2 3 (T "Detect & Select Installed Target" "检测并选择要卸载的已安装目标")
        $Detected = @()
        $SearchDirs = @($InstallDir, (Join-Path $env:ProgramFiles "Nexxara"), (Join-Path $env:LOCALAPPDATA "Nexxara")) | Where-Object { $_ } | Select-Object -Unique
        foreach ($d in $SearchDirs) {
            foreach ($b in @("nexxara.exe", "nexxara-seed.exe", "nexxara-core.exe")) {
                $cand = Join-Path $d $b
                if (Test-Path $cand) { $Detected += $cand }
            }
        }
        if ($Detected.Count -gt 0) {
            for ($i = 0; $i -lt $Detected.Count; $i++) {
                Write-Host ("  $($i + 1)) $($Detected[$i])")
            }
            $manualIdx = $Detected.Count + 1
            Write-Host ("  $manualIdx) " + (T "Specify another path manually" "手动输入其他安装路径"))
            $sel = Read-Prompt (T "Select target to uninstall [1-$manualIdx]" "请选择要卸载的目标 [1-$manualIdx]") "1"
            $selInt = 0
            if ([int]::TryParse($sel, [ref]$selInt) -and $selInt -ge 1 -and $selInt -le $Detected.Count) {
                $picked = $Detected[$selInt - 1]
                $InstallDir = Split-Path -Parent $picked
                $pickedFile = Split-Path -Leaf $picked
                $BuildProfile = switch ($pickedFile) {
                    "nexxara-seed.exe" { "seed" }
                    "nexxara-core.exe"  { "core" }
                    default             { "full" }
                }
            } else {
                $InstallDir = Read-Prompt (T "Installed directory" "程序安装目录") $DefaultInstall
                $bIn = Read-Prompt (T "Profile [full|seed|core]" "已安装档位 [full|seed|core]") "full"
                if ($bIn -in @("full", "seed", "core")) { $BuildProfile = $bIn }
            }
        } else {
            Write-Host ("  " + (T "No Nexxara binary detected in default directories." "未在默认目录检测到已安装的 Nexxara。")) -ForegroundColor Yellow
            if (-not (Read-YesNo (T "Specify a custom install path to uninstall manually?" "是否手动指定其他路径进行卸载？") $false)) {
                Write-Log (T "Nothing to uninstall. Exiting." "无需卸载，已退出。")
                exit 0
            }
            $InstallDir = Read-Prompt (T "Installed directory" "程序安装目录") $DefaultInstall
            $bIn = Read-Prompt (T "Profile [full|seed|core]" "已安装档位 [full|seed|core]") "full"
            if ($bIn -in @("full", "seed", "core")) { $BuildProfile = $bIn }
        }
        $Name = Read-Prompt (T "Windows service name" "Windows 服务名称") $Name
        $ConfigDir = Read-Prompt (T "Workspace config directory" "配置工作区目录") $DefaultConfig
        $Purge = Read-YesNo (T "Also purge config directory ($ConfigDir)?" "是否同时清空配置目录 ($ConfigDir)？") $false
        Write-Step 3 3 (T "Confirm Uninstall" "确认卸载")
        if (-not (Read-YesNo (T "Proceed with uninstall?" "确认执行卸载？") $false)) {
            Write-Log (T "Cancelled by user." "已取消操作。")
            exit 0
        }
    } else {
        if ($LocalDirect) {
            $TotalSteps = 3
            $SvcStep = 2
            $ConfirmStep = 3
            $BinHintName = switch ($BuildProfile) { "full" { "nexxara.exe" } "seed" { "nexxara-seed.exe" } "core" { "nexxara-core.exe" } }
            Write-Step 1 $TotalSteps (T "Confirm Local Artifact & Install Path" "确认本地产物与安装路径")
            Write-Host ("  " + (T "Local Artifact: " "本地产物：  ") + $Local)
            if ($LocalVersionLine) {
                Write-Host ("  " + (T "Binary Info:    " "二进制信息：") + $LocalVersionLine)
            }
            Write-Host ("  " + (T "Target Binary:  " "目标安装名：") + "$BuildProfile -> $BinHintName")
            $InstallDir = Read-Prompt (T "Binary install directory" "程序安装目录") $DefaultInstall
        } else {
            $TotalSteps = 5
            $SvcStep = 4
            $ConfirmStep = 5
            if (-not $ExplicitProfile) {
                # Step 2/5
                Write-Step 2 $TotalSteps (T "Select Binary Profile" "选择部署档位（Profile）")
                Write-Host ("  1) full  -> nexxara.exe       (" + (T "Full node: embedded Xray + nxrpc + Cluster + Admission + Graph" "全量节点：嵌入式 Xray + nxrpc + 集群 + 准入 + 图工作台") + ") [" + (T "default" "默认") + "]")
                Write-Host ("  2) seed -> nexxara-seed.exe (" + (T "Xray-less Cluster Seed: Control Plane + Signal + E2EE Relay" "无 Xray 轻量化集群核心节点：控制面 + 信令 + 中继") + ")")
                Write-Host ("  3) core  -> nexxara-core.exe  (" + (T "Minimal Layer 1+2 microkernel" "极简 L1+L2 微内核底座") + ")")
                $pChoice = Read-Prompt (T "Select profile [1-3]" "请选择档位 [1-3]") "1"
                $BuildProfile = switch ($pChoice) {
                    "2" { "seed" }
                    "seed" { "seed" }
                    "3" { "core" }
                    "core" { "core" }
                    default { "full" }
                }
            }
            # Step 3/5
            Write-Step 3 $TotalSteps (T "Artifact Source & Install Path" "选择安装来源与路径")
            $BinHintName = switch ($BuildProfile) { "full" { "nexxara.exe" } "seed" { "nexxara-seed.exe" } "core" { "nexxara-core.exe" } }
            $BinBaseHint = $BinHintName -replace '\.exe$', ''
            $LocalHint = ""
            foreach ($cand in @(".\$BinBaseHint-windows-amd64.exe", ".\$BinHintName", ".\bin\$BinHintName", ".\bin\release\$BinBaseHint-windows-amd64.exe")) {
                if (Test-Path $cand) { $LocalHint = $cand; break }
            }
            Write-Host ("  1) " + (T "GitHub Releases (online download + SHA256 verification)" "GitHub Releases 在线下载（强制 SHA256 校验）"))
            Write-Host ("  2) " + (T "Custom Mirror / Private HTTP Server" "自定义镜像源 / 内网 HTTP 源"))
            Write-Host ("  3) " + (T "Local offline .exe or .zip archive" "本地离线 .exe 或 .zip 压缩包"))
            $srcDef = if ($LocalHint) { "3" } else { "1" }
            $srcChoice = Read-Prompt (T "Select source [1-3]" "请选择安装来源 [1-3]") $srcDef
            switch ($srcChoice) {
                "2" {
                    $Mirror = Read-Prompt (T "Mirror base URL" "镜像根地址") ""
                    if (-not $Mirror) { throw (T "Mirror URL cannot be empty" "镜像地址不能为空") }
                    $Version = Read-Prompt (T "Release version tag (e.g. v1.0.0)" "发布版本号（如 v1.0.0）") "v1.0.0"
                }
                "3" {
                    $Local = Read-Prompt (T "Path to local .exe or .zip" "本地 .exe 或 .zip 路径") $LocalHint
                    if (-not $Local) { throw (T "Local path cannot be empty" "本地路径不能为空") }
                    $ExplicitProfile = $false
                    Invoke-ProbeLocalArtifact $Local
                    if ($LocalVersionLine) {
                        Write-Host ("  " + (T "Binary Info:    " "二进制信息：") + $LocalVersionLine)
                    }
                }
                default {
                    $Version = Read-Prompt (T "Release version tag" "安装版本（默认 latest）") $Version
                }
            }
            $InstallDir = Read-Prompt (T "Binary install directory" "程序安装目录") $DefaultInstall
        }

        # Windows Service & Workspace
        Write-Step $SvcStep $TotalSteps (T "Windows Service & Workspace" "Windows 后台服务与工作区")
        if (-not $IsAdmin) {
            Write-Host ("  " + (T "Note: Registering a Windows Service requires an Administrator PowerShell." "提示：注册 Windows 服务需要以管理员身份运行 PowerShell。")) -ForegroundColor Yellow
        }
        $Service = Read-YesNo (T "Register and start Nexxara as a Windows Service?" "是否注册并启动为 Windows 后台服务？") $IsAdmin

        if ($Service) {
            $defName = if ($BuildProfile -eq "seed" -and $Name -eq "nexxara") { "nexxara-seed" } else { $Name }
            $Name = Read-Prompt (T "Windows service name" "Windows 服务名称") $defName
            $defCfg = if ($Name -eq "nexxara") { $DefaultConfig } else { Join-Path $DefaultConfig $Name }
            $ConfigDir = Read-Prompt (T "Workspace & config directory" "工作区与配置目录") $defCfg
            $ApiListen = Read-Prompt (T "Management API listen address (api.listenAddr)" "管理 API 监听地址（api.listenAddr）") $ApiListen
            if ($BuildProfile -eq "full") {
                $Preset = Read-Prompt (T "Initial workspace preset [none|forward|exit|reverse|nxrpc]" "初始服务模板 [none|forward|exit|reverse|nxrpc]") "none"
            }
        }

        # Summary & Confirmation
        Write-Step $ConfirmStep $TotalSteps (T "Installation Summary & Confirmation" "安装总览与确认")
        Write-Host ("  " + (T "Profile:     " "部署档位：  ") + $BuildProfile)
        Write-Host ("  " + (T "InstallDir:  " "安装目录：  ") + $InstallDir)
        if ($Local) {
            Write-Host ("  " + (T "Source:      " "安装来源：  ") + "$Local (offline)")
        } elseif ($Mirror) {
            Write-Host ("  " + (T "Source:      " "安装来源：  ") + "$Mirror ($Version)")
        } else {
            Write-Host ("  " + (T "Source:      " "安装来源：  ") + "GitHub $Repo ($Version)")
        }
        Write-Host ("  " + (T "Win Service: " "后台服务：  ") + $(if ($Service) { "$Name ($ConfigDir, api=$ApiListen, preset=$Preset)" } else { T "disabled" "不托管" }))
        Write-Host ""
        if (-not (Read-YesNo (T "Start installation now?" "确认开始安装？") $true)) {
            Write-Log (T "Installation cancelled by user." "已取消安装。")
            exit 0
        }
    }
}

$BinBase = switch ($BuildProfile) {
    "full"  { "nexxara" }
    "seed" { "nexxara-seed" }
    "core"  { "nexxara-core" }
}
$BinFile = "$BinBase.exe"

if (-not $InstallDir) {
    $InstallDir = if ($IsAdmin) { Join-Path $env:ProgramFiles "Nexxara" } else { Join-Path $env:LOCALAPPDATA "Nexxara" }
}
if (-not $ConfigDir) {
    $BaseData = if ($env:ProgramData) { $env:ProgramData } else { "C:\ProgramData" }
    $ConfigDir = Join-Path $BaseData "Nexxara"
}

$TargetBin = Join-Path $InstallDir $BinFile
$CompDir = Join-Path $InstallDir "completions"
$CompFile = Join-Path $CompDir "$BinBase.ps1"
$ProfileMarker = "# nexxara-completion:$BinBase"

function Install-ShellCompletion {
    if ($NoCompletion) { return "" }
    try {
        $scriptText = (& $TargetBin completion powershell 2>$null | Out-String)
        if ([string]::IsNullOrWhiteSpace($scriptText)) { return "" }
        if ($BinBase -ne "nexxara") {
            $scriptText = $scriptText + "`nRegister-ArgumentCompleter -CommandName '$BinBase' -ScriptBlock `${__nexxaraCompleterBlock}`n"
        }
        New-Item -ItemType Directory -Path $CompDir -Force | Out-Null
        Set-Content -Path $CompFile -Value $scriptText -Encoding UTF8
        $psProfile = $global:PROFILE
        if ($psProfile) {
            $profDir = Split-Path -Parent $psProfile
            if ($profDir -and (-not (Test-Path $profDir))) {
                New-Item -ItemType Directory -Path $profDir -Force | Out-Null
            }
            $existing = if (Test-Path $psProfile) { Get-Content -Path $psProfile -Raw -ErrorAction SilentlyContinue } else { "" }
            if ($null -eq $existing -or ($existing -notlike "*$ProfileMarker*")) {
                $loader = "if (Test-Path `"$CompFile`") { . `"$CompFile`" } $ProfileMarker"
                Add-Content -Path $psProfile -Value $loader -Encoding UTF8
            }
        }
        Write-Ok "Installed PowerShell completion ($CompFile)"
        return $CompFile
    } catch {
        Write-Warning "Failed to install PowerShell completion: $_"
        return ""
    }
}

function Uninstall-ShellCompletion {
    try {
        if (Test-Path $CompFile) {
            Remove-Item -Force $CompFile -ErrorAction SilentlyContinue
            Write-Ok "Removed PowerShell completion ($CompFile)"
        }
        if ((Test-Path $CompDir) -and ((Get-ChildItem -Path $CompDir -Force | Measure-Object).Count -eq 0)) {
            Remove-Item -Force $CompDir -ErrorAction SilentlyContinue
        }
        $psProfile = $global:PROFILE
        if ($psProfile -and (Test-Path $psProfile)) {
            $lines = Get-Content -Path $psProfile -ErrorAction SilentlyContinue
            $filtered = $lines | Where-Object { $_ -notlike "*$ProfileMarker*" }
            if ($filtered.Count -ne $lines.Count) {
                Set-Content -Path $psProfile -Value $filtered -Encoding UTF8
                Write-Ok "Cleaned completion hook from $psProfile"
            }
        }
    } catch {
        Write-Warning "Failed to clean PowerShell completion: $_"
    }
}

if ($Uninstall) {
    Write-Log "Uninstalling $BinFile ($TargetBin)..."
    if ($DryRun) {
        Write-Log "[dry-run] would uninstall service '$Name' and remove $TargetBin"
        Write-Log "[dry-run] would remove PowerShell completion ($CompFile)"
        if ($Purge) { Write-Log "[dry-run] would purge $ConfigDir" }
        exit 0
    }
    if (Test-Path $TargetBin) {
        try { & $TargetBin service uninstall --name $Name 2>$null } catch {}
        Remove-Item -Force $TargetBin
        Write-Ok "Removed $TargetBin"
    }
    Uninstall-ShellCompletion
    if ($Purge -and (Test-Path $ConfigDir)) {
        Remove-Item -Recurse -Force $ConfigDir
        Write-Ok "Purged $ConfigDir"
    } else {
        Write-Log "Preserved config directory: $ConfigDir (pass -Purge to remove)"
    }
    exit 0
}

$Arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()) {
    "x64"   { "amd64" }
    "arm64" { "arm64" }
    default { throw "Unsupported Windows architecture: $_" }
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nexxara-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $StagedBin = Join-Path $TmpDir "nexxara.staged.exe"

    if ($Local) {
        if (-not (Test-Path $Local)) { throw "Local artifact not found: $Local" }
        if ($DryRun) {
            Invoke-ProbeLocalArtifact $Local
            $BinBase = switch ($BuildProfile) { "full" { "nexxara" } "seed" { "nexxara-seed" } "core" { "nexxara-core" } }
            $BinFile = "$BinBase.exe"
            $TargetBin = Join-Path $InstallDir $BinFile
            Write-Log "Installing $BinFile from local artifact: $Local"
        } else {
            if ($Local.EndsWith(".zip", [System.StringComparison]::OrdinalIgnoreCase)) {
                Expand-Archive -Path $Local -DestinationPath $TmpDir -Force
                $Found = Get-ChildItem -Path $TmpDir -Recurse -Filter "*.exe" | Select-Object -First 1
                if (-not $Found) { throw "Archive does not contain an executable .exe: $Local" }
                Copy-Item -Path $Found.FullName -Destination $StagedBin -Force
            } else {
                Copy-Item -Path $Local -Destination $StagedBin -Force
            }
            # Authoritative runtime probe during actual installation (never relies on filename).
            Apply-ProbedVersion (Invoke-ProbeVersion $StagedBin) $Local
            $BinBase = switch ($BuildProfile) { "full" { "nexxara" } "seed" { "nexxara-seed" } "core" { "nexxara-core" } }
            $BinFile = "$BinBase.exe"
            $TargetBin = Join-Path $InstallDir $BinFile
            Write-Log "Installing $BinFile from local artifact: $Local"
        }
    } else {
        if ($Version -eq "latest") {
            if ($Mirror) { throw "-Version must be specified explicitly when using -Mirror" }
            if ($DryRun) {
                $Version = "v1.0.0"
                Write-Log "[dry-run] using placeholder version $Version"
            } else {
                $Rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "nexxara-installer" }
                $Version = $Rel.tag_name
                if (-not $Version) { throw "Failed to resolve latest release tag from $Repo" }
            }
        }

        $Archive = "$BinBase-$Version-windows-$Arch.zip"
        $BaseUrl = if ($Mirror) { $Mirror.TrimEnd("/") } else { "https://github.com/$Repo/releases/download/$Version" }
        $ArchiveUrl = "$BaseUrl/$Archive"
        $SumsUrl = "$BaseUrl/SHA256SUMS"

        Write-Log "Target: $BinFile $Version (windows/$Arch)"
        Write-Log "Download: $ArchiveUrl"

        if (-not $DryRun) {
            $ArchivePath = Join-Path $TmpDir $Archive
            Invoke-WebRequest -Uri $ArchiveUrl -OutFile $ArchivePath -UseBasicParsing
            if (-not $InsecureSkipChecksum) {
                $SumsPath = Join-Path $TmpDir "SHA256SUMS"
                Invoke-WebRequest -Uri $SumsUrl -OutFile $SumsPath -UseBasicParsing
                $Expected = ""
                foreach ($line in Get-Content $SumsPath) {
                    $parts = $line.Trim() -split '\s+'
                    if ($parts.Length -ge 2 -and ($parts[1] -eq $Archive -or $parts[1] -eq "*$Archive")) {
                        $Expected = $parts[0].ToLowerInvariant()
                        break
                    }
                }
                if (-not $Expected) { throw "Checksum entry for $Archive not found in SHA256SUMS" }
                $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($Actual -ne $Expected) {
                    throw "SHA256 mismatch for $Archive (expected $Expected, got $Actual)"
                }
                Write-Ok "SHA256 checksum verified ($Actual)"
            }
            Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
            $Found = Get-ChildItem -Path $TmpDir -Recurse -Filter $BinFile | Select-Object -First 1
            if (-not $Found) { throw "Archive $Archive does not contain $BinFile" }
            Copy-Item -Path $Found.FullName -Destination $StagedBin -Force
            # Authoritative runtime probe on downloaded binary before installing.
            Apply-ProbedVersion (Invoke-ProbeVersion $StagedBin) $Archive
            $BinBase = switch ($BuildProfile) { "full" { "nexxara" } "seed" { "nexxara-seed" } "core" { "nexxara-core" } }
            $BinFile = "$BinBase.exe"
            $TargetBin = Join-Path $InstallDir $BinFile
        }
    }

    $CfgPath = if ($Name -eq "nexxara" -or $ConfigDir.EndsWith($Name)) {
        Join-Path $ConfigDir "manager.yaml"
    } else {
        Join-Path (Join-Path $ConfigDir $Name) "manager.yaml"
    }

    if ($DryRun) {
        Write-Log "[dry-run] would install to $TargetBin"
        if ($Service) {
            Write-Log "[dry-run] would run: $TargetBin service install --name $Name --config $CfgPath --init --api-listen $ApiListen --preset $Preset --start"
        }
        exit 0
    }

    & $StagedBin --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Staged binary failed --version self-check" }

    $ExistingSvc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    $WasRunning = ($null -ne $ExistingSvc -and $ExistingSvc.Status -eq 'Running')
    if ($WasRunning) {
        Write-Log "Stopping existing Windows service '$Name' before binary upgrade..."
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        $ExistingSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $BackupBin = ""
    if (Test-Path $TargetBin) {
        $BackupBin = "$TargetBin.bak"
        Copy-Item -Path $TargetBin -Destination $BackupBin -Force
    }
    try {
        Copy-Item -Path $StagedBin -Destination $TargetBin -Force
        & $TargetBin --version | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Installed binary self-check failed" }
    } catch {
        if ($BackupBin -and (Test-Path $BackupBin)) {
            Move-Item -Path $BackupBin -Destination $TargetBin -Force
        }
        if ($WasRunning) {
            Start-Service -Name $Name -ErrorAction SilentlyContinue
        }
        throw
    }

    $Scope = if ($IsAdmin) { "Machine" } else { "User" }
    $CurPath = [Environment]::GetEnvironmentVariable("Path", $Scope)
    if ($CurPath -notlike "*$InstallDir*") {
        $NewPath = if ($CurPath) { "$CurPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, $Scope)
        Write-Log "Added $InstallDir to $Scope PATH"
    }

    $InstalledComp = Install-ShellCompletion

    if ($Service) {
        if ($ExistingSvc) {
            Write-Log "Updating existing Windows service '$Name'..."
            & $TargetBin service uninstall --name $Name
            if ($LASTEXITCODE -ne 0) { throw "Windows service upgrade uninstall failed" }
        }
        & $TargetBin service install --name $Name --config $CfgPath --binary $TargetBin --init --api-listen $ApiListen --preset $Preset --start
        if ($LASTEXITCODE -ne 0) { throw "Windows service installation failed" }
    } elseif ($WasRunning) {
        Write-Log "Restarting existing Windows service '$Name' after binary upgrade..."
        Start-Service -Name $Name
    }

    if ($BackupBin -and (Test-Path $BackupBin)) {
        Remove-Item -Force $BackupBin
    }

    Write-Host ""
    Write-Host "==================================================" -ForegroundColor Green
    Write-Host ("  " + (T "Nexxara Installation Complete" "Nexxara 安装完成")) -ForegroundColor Green
    Write-Host "==================================================" -ForegroundColor Green
    Write-Host ("  " + (T "Binary: " "可执行文件：") + $TargetBin)
    if ($InstalledComp) {
        Write-Host ("  " + (T "Completion: " "Shell 补全：") + $InstalledComp)
    }

    if ($Service) {
        Write-Host ("  " + (T "Config: " "配置文件：  ") + $CfgPath)
        Write-Host ("  " + (T "Status: " "查看状态：  ") + "$BinFile service status --name $Name")
    } else {
        if ($BuildProfile -eq "seed") {
            Write-Host ("  " + (T "Start:  " "快速启动：  ") + "$BinFile init -i `"$ConfigDir`" --role seed; $BinFile serve -c `"$(Join-Path $ConfigDir 'manager.yaml')`"")
        } else {
            Write-Host ("  " + (T "Start:  " "快速启动：  ") + "$BinFile init -i `"$ConfigDir`"; $BinFile serve -c `"$(Join-Path $ConfigDir 'manager.yaml')`"")
        }
        if ($BuildProfile -ne "core") {
            Write-Host ("  " + (T "Join:   " "加入集群：  ") + "$BinFile join <nxj1-token> `"$ConfigDir`"")
        }
        Write-Host ("  " + (T "Service:" "托管服务：  ") + "$BinFile service install -i")
    }
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force $TmpDir
    }
}
