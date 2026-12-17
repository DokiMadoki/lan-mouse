[CmdletBinding()]
param(
    [switch]$Build,
    [switch]$NoLaunch,
    [switch]$StartWithWindows
)

$ErrorActionPreference = 'Stop'

$BundledExe = Join-Path $PSScriptRoot 'lan-mouse.exe'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$RepoExe = Join-Path $RepoRoot 'target\release\lan-mouse.exe'
$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\LanMouse'
$TargetExe = Join-Path $InstallDir 'lan-mouse.exe'
$UninstallScriptSrc = Join-Path $PSScriptRoot 'uninstall-windows.ps1'
$UninstallScriptDst = Join-Path $InstallDir 'uninstall.ps1'

$StartMenuShortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Lan Mouse.lnk'
$LegacyStartupShortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\Lan Mouse.lnk'
$UninstallRegKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\LanMouse'
$RunRegKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

if (-not $Build -and (Test-Path $BundledExe)) {
    $SourceExe = $BundledExe
} else {
    $SourceExe = $RepoExe
    if ($Build -or -not (Test-Path $SourceExe)) {
        Write-Host "Building release binary..." -ForegroundColor Cyan
        Push-Location $RepoRoot
        try {
            cargo build --release
            if ($LASTEXITCODE -ne 0) {
                throw "cargo build --release failed with exit code $LASTEXITCODE"
            }
        } finally {
            Pop-Location
        }
    }
}

if (-not (Test-Path $SourceExe)) {
    throw "Release binary not found at $SourceExe"
}

Write-Host "Stopping running Lan Mouse instances..." -ForegroundColor Cyan
$running = Get-Process -Name 'lan-mouse' -ErrorAction SilentlyContinue
if ($running) {
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 600
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

# Clean up legacy GTK DLLs and backup binaries from older builds
Get-ChildItem -Path $InstallDir -Filter '*.dll' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $InstallDir 'lan-mouse.exe.bak') -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $InstallDir 'lan-mouse.exe.orig') -Force -ErrorAction SilentlyContinue

Write-Host "Installing binary to $TargetExe..." -ForegroundColor Cyan
Copy-Item -Path $SourceExe -Destination $TargetExe -Force

if (Test-Path $UninstallScriptSrc) {
    Copy-Item -Path $UninstallScriptSrc -Destination $UninstallScriptDst -Force
}

Write-Host "Creating Start Menu shortcut at $StartMenuShortcut..." -ForegroundColor Cyan
$wsh = New-Object -ComObject WScript.Shell
$shortcut = $wsh.CreateShortcut($StartMenuShortcut)
$shortcut.TargetPath = $TargetExe
$shortcut.WorkingDirectory = $InstallDir
$shortcut.IconLocation = "$TargetExe,0"
$shortcut.Description = 'Lan Mouse — Encrypted Software KVM & Clipboard Sync'
$shortcut.Save()

if (Test-Path $LegacyStartupShortcut) {
    Write-Host "Removing legacy Startup folder shortcut (use in-app Start with Windows toggle instead)..." -ForegroundColor Yellow
    Remove-Item -Path $LegacyStartupShortcut -Force -ErrorAction SilentlyContinue
}

Write-Host "Registering Installed Apps entry..." -ForegroundColor Cyan
New-Item -Path $UninstallRegKey -Force | Out-Null
Set-ItemProperty -Path $UninstallRegKey -Name 'DisplayName' -Value 'Lan Mouse'
Set-ItemProperty -Path $UninstallRegKey -Name 'DisplayVersion' -Value '0.11.0'
Set-ItemProperty -Path $UninstallRegKey -Name 'Publisher' -Value 'Lan Mouse'
Set-ItemProperty -Path $UninstallRegKey -Name 'DisplayIcon' -Value "$TargetExe,0"
Set-ItemProperty -Path $UninstallRegKey -Name 'InstallLocation' -Value $InstallDir
Set-ItemProperty -Path $UninstallRegKey -Name 'UninstallString' -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$UninstallScriptDst`""
Set-ItemProperty -Path $UninstallRegKey -Name 'NoModify' -Value 1 -Type DWord
Set-ItemProperty -Path $UninstallRegKey -Name 'NoRepair' -Value 1 -Type DWord

if ($StartWithWindows) {
    New-Item -Path $RunRegKey -Force | Out-Null
    Set-ItemProperty -Path $RunRegKey -Name 'LanMouse' -Value "`"$TargetExe`" --minimized"
    Write-Host "Enabled Start with Windows (minimized to tray)." -ForegroundColor Green
}

Write-Host "Lan Mouse installed cleanly!" -ForegroundColor Green
Write-Host "  Executable : $TargetExe"
Write-Host "  Start Menu : $StartMenuShortcut"

if (-not $NoLaunch) {
    Write-Host "Launching Lan Mouse..." -ForegroundColor Cyan
    Start-Process -FilePath $TargetExe -WorkingDirectory $InstallDir
}
