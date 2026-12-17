# Lan Mouse

[![CI](https://github.com/DokiMadoki/lan-mouse/actions/workflows/rust.yml/badge.svg)](https://github.com/DokiMadoki/lan-mouse/actions/workflows/rust.yml) [![Release](https://github.com/DokiMadoki/lan-mouse/actions/workflows/release.yml/badge.svg)](https://github.com/DokiMadoki/lan-mouse/releases) [![License: GPL v3+](https://img.shields.io/badge/license-GPLv3%2B-blue.svg)](./LICENSE)

> **Fork & Attribution:** This repository is a modified fork of **[feschber/lan-mouse](https://github.com/feschber/lan-mouse)** (created by Ferdinand Schber and contributors), licensed under **GPL-3.0-or-later**. See [License & Credits](#license--credits) below.

Lan Mouse is a *cross-platform* mouse and keyboard sharing software (Software KVM switch) for Local Area Networks, similar to Universal Control on Apple devices. Control multiple Linux, Windows, and macOS PCs from a single mouse and keyboard over encrypted DTLS + mutual TLS.

![Lan Mouse UI Preview](/screenshots/dark.png?raw=true)

---

## Download & Install

Prebuilt binaries for **Windows** and **Linux** are published automatically on the **[Releases page](https://github.com/DokiMadoki/lan-mouse/releases)**.

### Windows (Standalone — No DLLs or Dependencies Needed)
1. Download **`lan-mouse-windows-x86_64.zip`** from the **[latest release](https://github.com/DokiMadoki/lan-mouse/releases)**.
2. Extract the zip anywhere.
3. Either:
   - **Run directly**: Double-click `lan-mouse.exe`, **or**
   - **Install to Start Menu**: Right-click `install-windows.ps1` → *Run with PowerShell* (or run in PowerShell):
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
     ```
     This installs `lan-mouse.exe` to `%LOCALAPPDATA%\Programs\LanMouse`, creates a **Start Menu** shortcut, and adds an **Installed Apps** uninstall entry.
4. *First launch note*: Because the community build is not signed with a paid Authenticode certificate, Windows SmartScreen may show *"Windows protected your PC"* once — click **More info → Run anyway**.

### Linux
- Download **`lan-mouse-linux-x86_64`** (or the `.deb` / `.AppImage` / `arm64` build) from the **[Releases page](https://github.com/DokiMadoki/lan-mouse/releases)**, make it executable (`chmod +x lan-mouse-linux-x86_64`), and run it.
- Or compile from source (see [Compiling from Source](#compiling-from-source)).

> **Firewall:** Make sure UDP and TCP port `4242` (or your configured port) are open between your PCs on your local network.

---

## What's New in This Fork

- **Pure-Rust Native GUI (`lan-mouse-gui`)**: Built with `egui` / `eframe` — ships as a single standalone ~9 MB Windows `.exe` with zero GTK DLLs, matching Windows 11 dark titlebar (`DwmSetWindowAttribute`), and 4 color themes (**Graphite Studio**, **Warm Obsidian**, **Nord Slate**, **Dusty Rose**).
- **Interactive Spatial Monitor Map**: Grab and drag peer monitors around your PC (`Left`, `Right`, `Top`, `Bottom`) to remap screen edges live, with **custom computer names** alongside hostnames/IPs.
- **Embedded Terminal / Logs Tab**: No stray black Windows console window — daemon logs stream live into the built-in **Terminal / Logs** tab with level filtering, search, copy, and auto-scroll.
- **Windows System Tray & Auto-Start**: Native Win32 tray icon with **Close to Tray**, right-click menu (**Open**, **Screen Lock**, **Quit**), and **Start with Windows (minimized)** toggle in Settings.
- **Corner Dead Zones & Edge Alignment**: Configurable corner dead zones (defaults to `64 px` so maximized Close `X` buttons and the Windows tray never accidentally switch screens) plus active edge range `%` sliders.
- **Toggleable Screen Lock (Game Mode)**: One-click header toggle, tray menu item, and selectable global hotkey (`Scroll Lock`, `Pause`, `Ctrl+Alt+L`, `Ctrl+Shift+L`, `F12`) to lock the cursor to the current screen.
- **Encrypted Image & Text Clipboard Sync**: Extends the mTLS TCP channel (`port 4242`) with **PNG screenshot sync (up to 16 MB)** in addition to UTF-8 text.
- **Quick LAN File Drop**: Drag and drop any file onto the Lan Mouse window (or click **Send File**) to stream it over the encrypted mTLS TCP channel directly into the peer's `Downloads` folder with SHA-256 verification.
- **Live Per-Peer Telemetry**: Shows mTLS clipboard/transfer connection status and live round-trip ping (`ms`) per peer.

---

## Encryption

Lan Mouse encrypts all network traffic using DTLS via [WebRTC.rs](https://github.com/webrtc-rs/webrtc) (UDP for input events) and mutual TLS via `rustls` (TCP on the same port for clipboard images/text, RTT ping, and LAN file transfers, reusing `lan-mouse.pem` and `authorized_fingerprints`).
There are currently no mitigations in place for timing side-channel attacks.

## OS Support

Most current desktop environments and operating systems are supported:
- GNOME >= 45
- KDE Plasma >= 6.1
- Most wlroots-based compositors (Sway >= 1.8, Hyprland, Wayfire)
- Windows 10 / 11
- macOS

### Caveats / Known Issues

> [!Important]
> - **X11** currently only has support for input emulation (can only be used on the receiving end).
> - **Sway / wlroots**: wlroots compositors without libei support on the receiving end currently do not handle modifier events on the client side when sending from a non-`layer-shell` backend.
> - **Wayfire**: Make sure to use a recent version and **add `shortcuts-inhibit` to the list of plugins in your wayfire config** for input capture to work.
> - **Windows**: The mouse cursor will be invisible when sending input to a Windows system if there is no physical mouse connected to that machine.

For details see [Detailed OS Support](#detailed-os-support).

---

## Compiling from Source

### Dependencies
- **Windows**: Only [Rust](https://www.rust-lang.org/tools/install) and MSVC build tools are required (no GTK / `gvsbuild` setup needed for the default `gui` build).
- **Ubuntu / Debian**:
  ```sh
  sudo apt install libx11-dev libxtst-dev
  ```
- **Arch Linux**:
  ```sh
  sudo pacman -S libx11 libxtst
  ```
- **Fedora**:
  ```sh
  sudo dnf install libXtst-devel libX11-devel
  ```

### Build & Install
```sh
git clone https://github.com/DokiMadoki/lan-mouse.git
cd lan-mouse
cargo build --release
```

- **Windows local install** (installs binary + Start Menu shortcut + Uninstall entry):
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1
  ```
- **Linux manual install**:
  ```sh
  sudo cp target/release/lan-mouse /usr/local/bin/
  ```
- **Optional legacy GTK4 frontend** (`--no-default-features` / `--features gtk`): See [Cargo.toml](./Cargo.toml).

---

## Usage

### GUI
1. Launch **Lan Mouse** on both PCs.
2. In **Devices**, click **+ Add Device**, enter the peer's IP/hostname (and an optional friendly **Name**), check the checkbox to activate it, and drag its box around your PC in the **Spatial Monitor Map** to set the screen edge.
3. On the receiving PC, open the **Security** tab and click **Authorize** when the incoming fingerprint prompt appears (or add the peer's SHA-256 fingerprint under `[authorized_fingerprints]`).

### Command Line Interface
```sh
lan-mouse cli help
lan-mouse cli list
```

### Daemon Mode & Systemd Service (Linux)
```sh
lan-mouse daemon
```
To auto-start on Linux with systemd:
```sh
cp service/lan-mouse.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now lan-mouse.service
```

---

## Configuration
Config file location:
- **Windows**: `%LOCALAPPDATA%\lan-mouse\config.toml`
- **Linux / macOS**: `$XDG_CONFIG_HOME/lan-mouse/config.toml` (defaults to `~/.config/lan-mouse/config.toml`)

```toml
port = 4242
clipboard = true
clipboard_images = true
corner_dead_zone_px = 64
edge_range_start_pct = 0
edge_range_end_pct = 100
screen_lock_enabled = false
close_to_tray = true
start_minimized = false
theme = "graphite_studio"

release_bind = [ "KeyLeftCtrl", "KeyLeftShift", "KeyLeftMeta", "KeyLeftAlt" ]

[authorized_fingerprints]
"bc:05:ab:7a:a4:de:88:8c:2f:92:ac:bc:b8:49:b8:24:0d:44:b3:e6:a4:ef:d7:0b:6c:69:6d:77:53:0b:14:80" = "archbox"

[[clients]]
name = "Arch Linux"
position = "right"
hostname = "192.168.0.106"
activate_on_startup = true
ips = ["192.168.0.106"]
```

---

## Detailed OS Support

### Input Emulation Support

| Desktop / Backend         | wlroots            | libei              | remote-desktop portal | windows            | macos              | x11                |
|---------------------------|--------------------|--------------------|-----------------------|--------------------|--------------------|--------------------|
| Wayland (wlroots)         | :heavy_check_mark: |                    |                       |                    |                    |                    |
| Wayland (KDE)             |                    | :heavy_check_mark: | :heavy_check_mark:    |                    |                    |                    |
| Wayland (GNOME)           |                    | :heavy_check_mark: | :heavy_check_mark:    |                    |                    |                    |
| Windows                   |                    |                    |                       | :heavy_check_mark: |                    |                    |
| macOS                     |                    |                    |                       |                    | :heavy_check_mark: |                    |
| X11                       |                    |                    |                       |                    |                    | :heavy_check_mark: |

### Input Capture Support

| Desktop / Backend         | layer-shell        | libei              | windows            | macos              | x11 |
|---------------------------|--------------------|--------------------|--------------------|--------------------|-----|
| Wayland (wlroots)         | :heavy_check_mark: |                    |                    |                    |     |
| Wayland (KDE)             | :heavy_check_mark: | :heavy_check_mark: |                    |                    |     |
| Wayland (GNOME)           |                    | :heavy_check_mark: |                    |                    |     |
| Windows                   |                    |                    | :heavy_check_mark: |                    |     |
| macOS                     |                    |                    |                    | :heavy_check_mark: |     |
| X11                       |                    |                    |                    |                    | WIP |

---

## License & Credits

- **Original Upstream Project**: **[feschber/lan-mouse](https://github.com/feschber/lan-mouse)** by Ferdinand Schber and upstream contributors.
- **License**: Distributed under the **GNU General Public License v3.0 or later ([GPL-3.0-or-later](./LICENSE))**. In accordance with GPL-3.0, this fork retains full attribution to the original authors, documents modifications made on top of upstream, and remains licensed under GPL-3.0-or-later with full source code available.
