$ErrorActionPreference = 'Stop'

$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\LanMouse'
$StartMenuShortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Lan Mouse.lnk'
$LegacyStartupShortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\Lan Mouse.lnk'
$UninstallRegKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\LanMouse'
$RunRegKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

Write-Host "Stopping running Lan Mouse instances..." -ForegroundColor Cyan
Get-Process -Name 'lan-mouse' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600

if (Test-Path $StartMenuShortcut) {
    Remove-Item -Path $StartMenuShortcut -Force -ErrorAction SilentlyContinue
}
if (Test-Path $LegacyStartupShortcut) {
    Remove-Item -Path $LegacyStartupShortcut -Force -ErrorAction SilentlyContinue
}
if (Test-Path $RunRegKey) {
    Remove-ItemProperty -Path $RunRegKey -Name 'LanMouse' -ErrorAction SilentlyContinue
}
if (Test-Path $UninstallRegKey) {
    Remove-Item -Path $UninstallRegKey -Recurse -Force -ErrorAction SilentlyContinue
}
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "Lan Mouse has been uninstalled." -ForegroundColor Green
