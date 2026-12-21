use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{
        Mutex,
        mpsc::{self, Receiver},
    },
    time::{Duration, Instant},
};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Layout, Pos2, Rect, RichText, ScrollArea, Sense,
    Stroke, StrokeKind, Ui, Vec2, ViewportCommand,
};
use lan_mouse_ipc::{
    ClientConfig, ClientHandle, ClientState, FrontendEvent, FrontendRequest, FrontendRequestWriter,
    Position, Status,
};
use log::Level;

use crate::{
    log_buffer::LogBuffer,
    theme::{self, Palette, ThemePreset},
    tray::{HotkeyPreset, TrayAction, TrayController, is_autostart_enabled, set_autostart_enabled},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Devices,
    Security,
    Settings,
    Logs,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    All,
    InfoPlus,
    WarnPlus,
    ErrorOnly,
}

struct ClientUiRow {
    handle: ClientHandle,
    config: ClientConfig,
    state: ClientState,
    name_buf: String,
    hostname_buf: String,
    port_buf: String,
    ips_buf: String,
    enter_hook_buf: String,
    leave_hook_buf: String,
    show_hooks: bool,
}

impl ClientUiRow {
    fn from_ipc(handle: ClientHandle, config: ClientConfig, state: ClientState) -> Self {
        let name_buf = config.name.clone().unwrap_or_default();
        let hostname_buf = config.hostname.clone().unwrap_or_default();
        let port_buf = config.port.to_string();
        let ips_buf = config
            .fix_ips
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let enter_hook_buf = config.cmd.clone().unwrap_or_default();
        let leave_hook_buf = config.leave_cmd.clone().unwrap_or_default();
        Self {
            handle,
            config,
            state,
            name_buf,
            hostname_buf,
            port_buf,
            ips_buf,
            enter_hook_buf,
            leave_hook_buf,
            show_hooks: false,
        }
    }

    fn sync_from_config(&mut self, config: ClientConfig) {
        self.name_buf = config.name.clone().unwrap_or_default();
        self.hostname_buf = config.hostname.clone().unwrap_or_default();
        self.port_buf = config.port.to_string();
        self.ips_buf = config
            .fix_ips
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        self.enter_hook_buf = config.cmd.clone().unwrap_or_default();
        self.leave_hook_buf = config.leave_cmd.clone().unwrap_or_default();
        self.config = config;
    }

    fn display_labels(&self) -> (String, Option<String>) {
        let addr_or_host = self
            .config
            .hostname
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_owned())
            .or_else(|| self.state.active_addr.map(|a| a.ip().to_string()))
            .or_else(|| self.config.fix_ips.first().map(|ip| ip.to_string()));

        if let Some(name) = self.config.name.as_deref().filter(|s| !s.trim().is_empty()) {
            (name.to_owned(), addr_or_host)
        } else if let Some(host) = addr_or_host {
            (host, None)
        } else {
            (format!("Peer #{}", self.handle), None)
        }
    }
}

struct PeerChannelTelemetry {
    connected: bool,
    rtt_ms: Option<u32>,
}

struct ActiveTransfer {
    filename: String,
    bytes_done: u64,
    total_bytes: u64,
    direction: String,
    peer_ip: IpAddr,
    completed: bool,
    error: Option<String>,
    updated_at: Instant,
}

struct PendingAuth {
    fingerprint: String,
    label_buf: String,
}

struct Toast {
    message: String,
    is_error: bool,
    expires_at: Instant,
}

pub struct GuiOptions {
    pub local_commit: [u8; 8],
    pub start_minimized: bool,
    pub close_to_tray: bool,
    pub initial_screen_lock: bool,
    pub initial_hotkey: Option<String>,
    pub initial_theme: Option<String>,
    pub log_buffer: LogBuffer,
}

pub struct LanMouseApp {
    local_commit: String,
    local_pc_name: String,
    tx: Mutex<FrontendRequestWriter>,
    event_rx: Receiver<FrontendEvent>,
    tray_rx: Receiver<TrayAction>,
    tray: TrayController,

    theme_preset: ThemePreset,
    palette: Palette,

    tab: Tab,
    clients: Vec<ClientUiRow>,
    capture_status: Status,
    emulation_status: Status,
    listen_port_buf: String,
    local_fingerprint: String,
    authorized_keys: HashMap<String, String>,
    pending_auths: Vec<PendingAuth>,

    // Spatial monitor drag state: (handle, current_snapped_pos)
    dragging_peer: Option<(ClientHandle, Position)>,

    // Telemetry & Transfers
    peer_channels: HashMap<IpAddr, PeerChannelTelemetry>,
    last_clipboard_badge: Option<(String, Instant)>,
    transfers: Vec<ActiveTransfer>,
    toasts: VecDeque<Toast>,

    // Settings
    screen_lock: bool,
    hotkey_preset: HotkeyPreset,
    dead_zone_px: u32,
    range_start_pct: u8,
    range_end_pct: u8,
    clipboard_enabled: bool,
    clipboard_images_enabled: bool,
    close_to_tray: bool,
    start_minimized: bool,
    autostart_windows: bool,

    // Logs tab
    log_buffer: LogBuffer,
    log_filter: LogFilter,
    log_search: String,
    log_autoscroll: bool,

    // Lifecycle
    quitting: bool,
    startup_frames: u8,
    pending_focus: bool,
    chrome_applied: bool,
}

fn detect_local_pc_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "THIS PC".to_owned())
}

impl LanMouseApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        opts: GuiOptions,
        mut tx: FrontendRequestWriter,
        event_rx: Receiver<FrontendEvent>,
    ) -> Self {
        let theme_preset = ThemePreset::from_config_str(opts.initial_theme.as_deref());
        let palette = theme::apply_theme(&cc.egui_ctx, theme_preset);

        let initial_hotkey = HotkeyPreset::from_config_str(opts.initial_hotkey.as_deref());
        let (tray_tx, tray_rx) = mpsc::channel();
        let tray = TrayController::start(
            tray_tx,
            cc.egui_ctx.clone(),
            opts.initial_screen_lock,
            initial_hotkey,
        );

        let local_commit = std::str::from_utf8(&opts.local_commit)
            .unwrap_or("????????")
            .to_owned();

        let _ = tx.request(FrontendRequest::Sync);

        Self {
            local_commit,
            local_pc_name: detect_local_pc_name(),
            tx: Mutex::new(tx),
            event_rx,
            tray_rx,
            tray,
            theme_preset,
            palette,
            tab: Tab::Devices,
            clients: Vec::new(),
            capture_status: Status::Disabled,
            emulation_status: Status::Disabled,
            listen_port_buf: lan_mouse_ipc::DEFAULT_PORT.to_string(),
            local_fingerprint: String::new(),
            authorized_keys: HashMap::new(),
            pending_auths: Vec::new(),
            dragging_peer: None,
            peer_channels: HashMap::new(),
            last_clipboard_badge: None,
            transfers: Vec::new(),
            toasts: VecDeque::new(),
            screen_lock: opts.initial_screen_lock,
            hotkey_preset: initial_hotkey,
            dead_zone_px: 64,
            range_start_pct: 0,
            range_end_pct: 100,
            clipboard_enabled: true,
            clipboard_images_enabled: true,
            close_to_tray: opts.close_to_tray,
            start_minimized: opts.start_minimized,
            autostart_windows: is_autostart_enabled(),
            log_buffer: opts.log_buffer,
            log_filter: LogFilter::All,
            log_search: String::new(),
            log_autoscroll: true,
            quitting: false,
            startup_frames: 0,
            pending_focus: false,
            chrome_applied: false,
        }
    }

    fn set_theme(&mut self, ctx: &egui::Context, preset: ThemePreset, persist: bool) {
        self.theme_preset = preset;
        self.palette = theme::apply_theme(ctx, preset);
        crate::apply_windows_chrome(self.palette.bg_void);
        if persist {
            self.persist_ui_prefs();
        }
    }

    fn persist_ui_prefs(&self) {
        self.send_req(FrontendRequest::SetUiPrefs {
            close_to_tray: self.close_to_tray,
            start_minimized: self.start_minimized,
            screen_lock_hotkey: Some(self.hotkey_preset.as_config_str().to_owned()),
            theme: Some(self.theme_preset.as_config_str().to_owned()),
        });
    }

    fn send_req(&self, req: FrontendRequest) {
        if let Err(e) = self.tx.lock().unwrap().request(req) {
            log::error!("IPC request failed: {e}");
        }
    }

    fn push_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        if self.toasts.len() >= 4 {
            self.toasts.pop_front();
        }
        self.toasts.push_back(Toast {
            message: msg.into(),
            is_error,
            expires_at: Instant::now() + Duration::from_secs(4),
        });
    }

    fn toggle_screen_lock(&mut self) {
        let next = !self.screen_lock;
        self.screen_lock = next;
        self.tray.set_screen_locked(next);
        self.send_req(FrontendRequest::SetScreenLock(next));
        self.push_toast(
            if next {
                "Screen Lock ON — cursor locked to this PC"
            } else {
                "Screen Lock OFF — edge switching active"
            },
            false,
        );
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                FrontendEvent::Enumerate(list) => {
                    self.clients = list
                        .into_iter()
                        .map(|(h, c, s)| ClientUiRow::from_ipc(h, c, s))
                        .collect();
                }
                FrontendEvent::Created(handle, cfg, state) => {
                    if let Some(existing) = self.clients.iter_mut().find(|c| c.handle == handle) {
                        existing.sync_from_config(cfg);
                        existing.state = state;
                    } else {
                        self.clients.push(ClientUiRow::from_ipc(handle, cfg, state));
                    }
                }
                FrontendEvent::Deleted(handle) => {
                    self.clients.retain(|c| c.handle != handle);
                }
                FrontendEvent::State(handle, cfg, state) => {
                    if let Some(row) = self.clients.iter_mut().find(|c| c.handle == handle) {
                        row.sync_from_config(cfg);
                        row.state = state;
                    } else {
                        self.clients.push(ClientUiRow::from_ipc(handle, cfg, state));
                    }
                }
                FrontendEvent::PortChanged(port, err) => {
                    self.listen_port_buf = port.to_string();
                    if let Some(msg) = err {
                        self.push_toast(format!("Port change failed: {msg}"), true);
                    }
                }
                FrontendEvent::CaptureStatus(s) => self.capture_status = s,
                FrontendEvent::EmulationStatus(s) => self.emulation_status = s,
                FrontendEvent::AuthorizedUpdated(keys) => self.authorized_keys = keys,
                FrontendEvent::PublicKeyFingerprint(fp) => self.local_fingerprint = fp,
                FrontendEvent::ConnectionAttempt { fingerprint } => {
                    if !self
                        .pending_auths
                        .iter()
                        .any(|p| p.fingerprint == fingerprint)
                    {
                        self.pending_auths.push(PendingAuth {
                            fingerprint,
                            label_buf: String::new(),
                        });
                        self.push_toast(
                            "New peer authorization requested (see Security tab)",
                            false,
                        );
                    }
                }
                FrontendEvent::DeviceConnected { addr, .. } => {
                    self.push_toast(format!("Device connected: {addr}"), false);
                }
                FrontendEvent::DeviceEntered { addr, pos, .. } => {
                    self.push_toast(format!("Incoming cursor from {addr} ({pos})"), false);
                }
                FrontendEvent::IncomingDisconnected(addr) => {
                    self.push_toast(format!("Peer disconnected: {addr}"), false);
                }
                FrontendEvent::Error(e) => self.push_toast(e, true),
                FrontendEvent::ScreenLockChanged(locked) => {
                    self.screen_lock = locked;
                    self.tray.set_screen_locked(locked);
                }
                FrontendEvent::EdgeConfigChanged {
                    dead_zone_px,
                    range_start_pct,
                    range_end_pct,
                } => {
                    self.dead_zone_px = dead_zone_px;
                    self.range_start_pct = range_start_pct;
                    self.range_end_pct = range_end_pct;
                }
                FrontendEvent::ClipboardConfigChanged {
                    enabled,
                    images_enabled,
                } => {
                    self.clipboard_enabled = enabled;
                    self.clipboard_images_enabled = images_enabled;
                }
                FrontendEvent::PeerChannelStatus {
                    ip,
                    connected,
                    rtt_ms,
                } => {
                    self.peer_channels
                        .insert(ip, PeerChannelTelemetry { connected, rtt_ms });
                }
                FrontendEvent::ClipboardActivity {
                    kind,
                    direction,
                    bytes,
                    ..
                } => {
                    let kb = (bytes as f64 / 1024.0).max(0.1);
                    let label = if bytes >= 1024 {
                        format!("Clipboard {direction}: {kind} ({kb:.1} KB)")
                    } else {
                        format!("Clipboard {direction}: {kind} ({bytes} B)")
                    };
                    self.last_clipboard_badge = Some((label.clone(), Instant::now()));
                    self.push_toast(label, false);
                }
                FrontendEvent::FileTransferStatus {
                    filename,
                    bytes_done,
                    total_bytes,
                    direction,
                    peer_ip,
                    completed,
                    error,
                } => {
                    if let Some(err) = &error {
                        self.push_toast(format!("Transfer failed ({filename}): {err}"), true);
                    } else if completed {
                        let action = if direction == "send" {
                            format!("Sent '{filename}' to {peer_ip}")
                        } else {
                            format!("Saved '{filename}' to Downloads")
                        };
                        self.push_toast(action, false);
                    }
                    if let Some(existing) = self.transfers.iter_mut().find(|t| {
                        t.filename == filename && t.peer_ip == peer_ip && t.direction == direction
                    }) {
                        existing.bytes_done = bytes_done;
                        existing.total_bytes = total_bytes;
                        existing.completed = completed;
                        existing.error = error;
                        existing.updated_at = Instant::now();
                    } else {
                        self.transfers.push(ActiveTransfer {
                            filename,
                            bytes_done,
                            total_bytes,
                            direction,
                            peer_ip,
                            completed,
                            error,
                            updated_at: Instant::now(),
                        });
                    }
                }
                FrontendEvent::UiPrefsChanged {
                    close_to_tray,
                    start_minimized,
                    screen_lock_hotkey,
                    theme,
                } => {
                    self.close_to_tray = close_to_tray;
                    self.start_minimized = start_minimized;
                    let preset = HotkeyPreset::from_config_str(screen_lock_hotkey.as_deref());
                    if preset != self.hotkey_preset {
                        self.hotkey_preset = preset;
                        self.tray.set_hotkey(preset);
                    }
                    if let Some(t) = theme {
                        let target = ThemePreset::from_config_str(Some(&t));
                        if target != self.theme_preset {
                            self.set_theme(ctx, target, false);
                        }
                    }
                }
                FrontendEvent::NoSuchClient(_) => {}
            }
        }

        while let Ok(action) = self.tray_rx.try_recv() {
            match action {
                TrayAction::Open => {
                    self.startup_frames = 2;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    self.pending_focus = true;
                }
                TrayAction::ToggleScreenLock => self.toggle_screen_lock(),
                TrayAction::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
    }

    fn render_header(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = self.palette;
        let header_frame = egui::Frame::new()
            .fill(p.bg_surface)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(egui::Margin::symmetric(16, 12));

        let mut next_theme: Option<ThemePreset> = None;

        header_frame.show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Lan Mouse")
                                .size(21.0)
                                .strong()
                                .color(p.text_primary),
                        );
                        ui.add_space(4.0);
                        status_dot_badge(
                            ui,
                            &format!("{} · {}", self.local_pc_name, self.local_commit),
                            p.accent_primary,
                            &p,
                        );
                    });
                    ui.label(
                        RichText::new("Encrypted KVM, screenshot clipboard & LAN file drop")
                            .size(12.0)
                            .color(p.text_muted),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let quit_btn =
                        egui::Button::new(RichText::new("Quit").size(12.5).color(p.text_muted))
                            .fill(p.bg_card_alt)
                            .corner_radius(CornerRadius::same(8));
                    if ui
                        .add_sized([56.0, 28.0], quit_btn)
                        .on_hover_text("Exit daemon and GUI")
                        .clicked()
                    {
                        self.quitting = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }

                    // Toggleable Screen Lock (Game Mode) button
                    let (lock_label, lock_bg, lock_fg, lock_stroke) = if self.screen_lock {
                        (
                            "● Screen Lock: ON",
                            Color32::from_rgba_unmultiplied(
                                p.danger.r(),
                                p.danger.g(),
                                p.danger.b(),
                                32,
                            ),
                            p.danger,
                            Stroke::new(1.2_f32, p.danger),
                        )
                    } else {
                        (
                            "○ Screen Lock: OFF",
                            p.bg_card_alt,
                            p.text_primary,
                            Stroke::new(1.0_f32, p.border_subtle),
                        )
                    };
                    let lock_btn = egui::Button::new(
                        RichText::new(lock_label).size(12.5).strong().color(lock_fg),
                    )
                    .fill(lock_bg)
                    .stroke(lock_stroke)
                    .corner_radius(CornerRadius::same(8));
                    if ui
                        .add_sized([152.0, 28.0], lock_btn)
                        .on_hover_text("Toggle Screen Lock (Game Mode) to keep cursor on this PC")
                        .clicked()
                    {
                        self.toggle_screen_lock();
                    }

                    // Quick theme picker in header
                    let mut selected = self.theme_preset;
                    egui::ComboBox::from_id_salt("header_theme_combo")
                        .selected_text(selected.short_label())
                        .width(104.0)
                        .show_ui(ui, |ui| {
                            for &preset in ThemePreset::ALL {
                                if ui
                                    .selectable_value(&mut selected, preset, preset.short_label())
                                    .clicked()
                                {
                                    next_theme = Some(preset);
                                }
                            }
                        });
                });
            });

            ui.add_space(10.0);

            // Navigation tabs
            ui.horizontal(|ui| {
                self.tab_button(ui, Tab::Devices, "Devices");
                let sec_label = if self.pending_auths.is_empty() {
                    "Security".to_owned()
                } else {
                    format!("Security ({})", self.pending_auths.len())
                };
                self.tab_button(ui, Tab::Security, &sec_label);
                self.tab_button(ui, Tab::Settings, "Settings");
                self.tab_button(ui, Tab::Logs, "Terminal / Logs");
            });
        });

        if let Some(preset) = next_theme {
            self.set_theme(ctx, preset, true);
        }
    }

    fn tab_button(&mut self, ui: &mut Ui, tab: Tab, label: &str) {
        let p = self.palette;
        let selected = self.tab == tab;
        let fill = if selected {
            p.bg_tab_selected
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if selected {
            Stroke::new(1.3_f32, p.accent_primary)
        } else {
            Stroke::new(1.0_f32, Color32::TRANSPARENT)
        };
        let text_col = if selected {
            p.accent_soft
        } else {
            p.text_muted
        };
        let btn = egui::Button::new(RichText::new(label).size(13.5).strong().color(text_col))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(10));
        if ui.add_sized([116.0, 28.0], btn).clicked() {
            self.tab = tab;
        }
    }

    fn render_devices_tab(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = self.palette;

        // Status & Telemetry strip
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let cap_ok = self.capture_status == Status::Enabled;
                status_dot_badge(
                    ui,
                    if cap_ok {
                        "Capture: Ready"
                    } else {
                        "Capture: Disabled"
                    },
                    if cap_ok { p.ok } else { p.danger },
                    &p,
                );
                if !cap_ok && ui.small_button("Re-enable").clicked() {
                    self.send_req(FrontendRequest::EnableCapture);
                }

                let emu_ok = self.emulation_status == Status::Enabled;
                status_dot_badge(
                    ui,
                    if emu_ok {
                        "Emulation: Ready"
                    } else {
                        "Emulation: Disabled"
                    },
                    if emu_ok { p.ok } else { p.danger },
                    &p,
                );
                if !emu_ok && ui.small_button("Re-enable").clicked() {
                    self.send_req(FrontendRequest::EnableEmulation);
                }

                let cb_text = match (self.clipboard_enabled, self.clipboard_images_enabled) {
                    (true, true) => "Clipboard: Text + PNG",
                    (true, false) => "Clipboard: Text Only",
                    (false, _) => "Clipboard: Paused",
                };
                status_dot_badge(
                    ui,
                    cb_text,
                    if self.clipboard_enabled { p.ok } else { p.warn },
                    &p,
                );

                if let Some((badge, at)) = &self.last_clipboard_badge {
                    if at.elapsed() < Duration::from_secs(12) {
                        status_dot_badge(ui, badge, p.accent_primary, &p);
                    }
                }
            });
        });

        ui.add_space(6.0);

        // Interactive Spatial Monitor Map + Drop Zone
        self.render_monitor_visualizer(ui, ctx);

        ui.add_space(6.0);

        // Active / recent file transfers
        self.transfers
            .retain(|t| !t.completed || t.updated_at.elapsed() < Duration::from_secs(15));
        if !self.transfers.is_empty() {
            theme::card_frame(&p).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("LAN File Transfers")
                        .strong()
                        .color(p.text_primary),
                );
                for t in &self.transfers {
                    let frac = if t.total_bytes == 0 {
                        1.0
                    } else {
                        (t.bytes_done as f32 / t.total_bytes as f32).clamp(0.0, 1.0)
                    };
                    ui.horizontal(|ui| {
                        let dir_tag = if t.direction == "send" { "->" } else { "<-" };
                        ui.label(
                            RichText::new(format!("{dir_tag} {} ({})", t.filename, t.peer_ip))
                                .size(12.5)
                                .color(p.text_primary),
                        );
                        if let Some(err) = &t.error {
                            ui.label(RichText::new(err).size(12.0).color(p.danger));
                        } else {
                            ui.add(
                                egui::ProgressBar::new(frac)
                                    .desired_width(180.0)
                                    .text(format!("{:.0}%", frac * 100.0)),
                            );
                        }
                    });
                }
            });
            ui.add_space(6.0);
        }

        // Peer header + Add button
        ui.allocate_ui_with_layout(
            Vec2::new(ui.available_width(), 30.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.label(
                    RichText::new(format!("Connected Peers ({})", self.clients.len()))
                        .size(16.0)
                        .strong()
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let add_btn = egui::Button::new(
                        RichText::new("+ Add Device").strong().color(p.on_accent),
                    )
                    .fill(p.accent_primary)
                    .corner_radius(CornerRadius::same(10));
                    if ui.add_sized([118.0, 28.0], add_btn).clicked() {
                        self.send_req(FrontendRequest::Create);
                    }

                    if ui
                        .add_sized([132.0, 28.0], egui::Button::new("Drop / Send File..."))
                        .on_hover_text("Pick a file to send over encrypted mTLS to active peers")
                        .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                            self.send_req(FrontendRequest::SendFile {
                                peer_ip: None,
                                path: path.to_string_lossy().into_owned(),
                            });
                        }
                    }
                });
            },
        );

        ui.add_space(4.0);

        if self.clients.is_empty() {
            theme::card_frame(&p).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new("No remote devices configured yet")
                            .size(15.0)
                            .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new("Click '+ Add Device' to link your Linux or Windows PC.")
                            .size(12.5)
                            .color(p.text_muted),
                    );
                    ui.add_space(12.0);
                });
            });
            return;
        }

        let mut pending_actions: Vec<FrontendRequest> = Vec::new();
        let mut send_file_for_ip: Option<IpAddr> = None;

        for row in &mut self.clients {
            let is_active = row.state.active;
            let frame = theme::card_frame(&p);

            let telemetry = row
                .state
                .active_addr
                .and_then(|a| self.peer_channels.get(&a.ip()))
                .or_else(|| {
                    row.state
                        .ips
                        .iter()
                        .find_map(|ip| self.peer_channels.get(ip))
                });

            let (primary_title, subtitle) = row.display_labels();

            frame.show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 28.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        let mut active_val = row.state.active;
                        if ui.checkbox(&mut active_val, "").clicked() {
                            pending_actions.push(FrontendRequest::Activate(row.handle, active_val));
                        }

                        ui.label(
                            RichText::new(&primary_title)
                                .size(15.5)
                                .strong()
                                .color(p.text_primary),
                        );
                        if let Some(sub) = &subtitle {
                            ui.label(RichText::new(sub).size(12.5).color(p.text_muted));
                        }

                        if row.state.alive {
                            status_dot_badge(ui, "Input Linked", p.ok, &p);
                        } else if is_active {
                            status_dot_badge(ui, "Waiting", p.warn, &p);
                        } else {
                            status_dot_badge(ui, "Inactive", p.text_muted, &p);
                        }

                        if let Some(ch) = telemetry {
                            if ch.connected {
                                let label = match ch.rtt_ms {
                                    Some(ms) => format!("mTLS · {ms} ms"),
                                    None => "mTLS · Connected".to_owned(),
                                };
                                status_dot_badge(ui, &label, p.accent_primary, &p);
                            }
                        }

                        if let Some(peer_commit) = row.state.peer_commit {
                            let peer_str = std::str::from_utf8(&peer_commit).unwrap_or("????????");
                            if peer_str != self.local_commit {
                                status_dot_badge(ui, &format!("Build {peer_str}"), p.warn, &p);
                            }
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let del_btn = egui::Button::new(
                                RichText::new("Remove").size(12.0).color(p.danger),
                            )
                            .fill(p.bg_card_alt)
                            .corner_radius(CornerRadius::same(8));
                            if ui.add_sized([74.0, 26.0], del_btn).clicked() {
                                pending_actions.push(FrontendRequest::Delete(row.handle));
                            }

                            if let Some(target_ip) = row
                                .state
                                .active_addr
                                .map(|a| a.ip())
                                .or_else(|| row.state.ips.iter().next().copied())
                            {
                                if ui
                                    .add_sized([84.0, 26.0], egui::Button::new("Send File"))
                                    .on_hover_text(
                                        "Stream a file directly to this peer's Downloads folder",
                                    )
                                    .clicked()
                                {
                                    send_file_for_ip = Some(target_ip);
                                }
                            }
                        });
                    },
                );

                ui.add_space(8.0);

                egui::Grid::new(format!("peer_grid_{}", row.handle))
                    .num_columns(5)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        // Row 1: Computer Name | Input | Apply Name | Edge | ComboBox
                        field_label(ui, 72.0, "Name", &p);
                        let name_resp = ui.add_sized(
                            [250.0, 28.0],
                            styled_input(&mut row.name_buf, "e.g. Arch Linux / Workstation"),
                        );
                        if (name_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                            || ui
                                .add_sized([92.0, 28.0], egui::Button::new("Apply Name"))
                                .clicked()
                        {
                            let val = row.name_buf.trim().to_owned();
                            let opt = if val.is_empty() { None } else { Some(val) };
                            pending_actions.push(FrontendRequest::UpdateName(row.handle, opt));
                        }

                        field_label(ui, 44.0, "Edge", &p);
                        let mut selected_pos = row.config.pos;
                        egui::ComboBox::from_id_salt(format!("pos_{}", row.handle))
                            .selected_text(selected_pos.to_string())
                            .width(104.0)
                            .height(140.0)
                            .show_ui(ui, |ui| {
                                for pos in [
                                    Position::Left,
                                    Position::Right,
                                    Position::Top,
                                    Position::Bottom,
                                ] {
                                    if ui
                                        .selectable_value(&mut selected_pos, pos, pos.to_string())
                                        .clicked()
                                    {
                                        pending_actions.push(FrontendRequest::UpdatePosition(
                                            row.handle,
                                            selected_pos,
                                        ));
                                    }
                                }
                            });
                        ui.end_row();

                        // Row 2: Hostname | Input | Apply Host | Port | Input + Set
                        field_label(ui, 72.0, "Hostname", &p);
                        let host_resp = ui.add_sized(
                            [250.0, 28.0],
                            styled_input(&mut row.hostname_buf, "e.g. archbox.local"),
                        );
                        if (host_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                            || ui
                                .add_sized([92.0, 28.0], egui::Button::new("Apply Host"))
                                .clicked()
                        {
                            let val = row.hostname_buf.trim().to_owned();
                            let opt = if val.is_empty() { None } else { Some(val) };
                            pending_actions.push(FrontendRequest::UpdateHostname(row.handle, opt));
                        }

                        field_label(ui, 44.0, "Port", &p);
                        ui.allocate_ui_with_layout(
                            Vec2::new(150.0, 28.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                let port_resp = ui.add_sized(
                                    [82.0, 28.0],
                                    styled_input(&mut row.port_buf, "4242"),
                                );
                                if (port_resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                                    || ui
                                        .add_sized([54.0, 28.0], egui::Button::new("Set"))
                                        .clicked()
                                {
                                    if let Ok(port) = row.port_buf.trim().parse::<u16>() {
                                        pending_actions
                                            .push(FrontendRequest::UpdatePort(row.handle, port));
                                    }
                                }
                            },
                        );
                        ui.end_row();

                        // Row 3: Fixed IPs | Input | Apply IPs | (empty) | (empty)
                        field_label(ui, 72.0, "Fixed IPs", &p);
                        let ips_resp = ui.add_sized(
                            [250.0, 28.0],
                            styled_input(&mut row.ips_buf, "192.168.1.50"),
                        );
                        if (ips_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                            || ui
                                .add_sized([92.0, 28.0], egui::Button::new("Apply IPs"))
                                .clicked()
                        {
                            let parsed: Vec<IpAddr> = row
                                .ips_buf
                                .split(',')
                                .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                                .collect();
                            pending_actions.push(FrontendRequest::UpdateFixIps(row.handle, parsed));
                        }
                        ui.label("");
                        ui.label("");
                        ui.end_row();
                    });

                if !row.state.dns_ips.is_empty() || row.state.resolving {
                    ui.add_space(4.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), 28.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            let dns_text = if row.state.resolving {
                                "DNS: resolving...".to_owned()
                            } else {
                                let list = row
                                    .state
                                    .dns_ips
                                    .iter()
                                    .map(|i| i.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                format!("DNS: {list}")
                            };
                            ui.label(RichText::new(dns_text).size(12.0).color(p.text_muted));
                            if ui
                                .add_sized([96.0, 26.0], egui::Button::new("Refresh DNS"))
                                .clicked()
                            {
                                pending_actions.push(FrontendRequest::ResolveDns(row.handle));
                            }
                        },
                    );
                }

                // Collapsible enter/leave hooks
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    let toggle_label = if row.show_hooks { "v Hooks" } else { "> Hooks" };
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(toggle_label).size(12.0).color(p.text_muted),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        row.show_hooks = !row.show_hooks;
                    }
                });
                if row.show_hooks {
                    egui::Grid::new(format!("peer_hooks_{}", row.handle))
                        .num_columns(3)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            field_label(ui, 72.0, "Enter Hook", &p);
                            ui.add_sized(
                                [360.0, 28.0],
                                styled_input(
                                    &mut row.enter_hook_buf,
                                    "Command run when cursor enters peer",
                                ),
                            );
                            if ui
                                .add_sized([72.0, 28.0], egui::Button::new("Save"))
                                .clicked()
                            {
                                let v = row.enter_hook_buf.trim().to_owned();
                                pending_actions.push(FrontendRequest::UpdateEnterHook(
                                    row.handle,
                                    if v.is_empty() { None } else { Some(v) },
                                ));
                            }
                            ui.end_row();

                            field_label(ui, 72.0, "Leave Hook", &p);
                            ui.add_sized(
                                [360.0, 28.0],
                                styled_input(
                                    &mut row.leave_hook_buf,
                                    "Command run when cursor returns",
                                ),
                            );
                            if ui
                                .add_sized([72.0, 28.0], egui::Button::new("Save"))
                                .clicked()
                            {
                                let v = row.leave_hook_buf.trim().to_owned();
                                pending_actions.push(FrontendRequest::UpdateLeaveHook(
                                    row.handle,
                                    if v.is_empty() { None } else { Some(v) },
                                ));
                            }
                            ui.end_row();
                        });
                }
            });
            ui.add_space(4.0);
        }

        for req in pending_actions {
            self.send_req(req);
        }

        if let Some(ip) = send_file_for_ip {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                self.send_req(FrontendRequest::SendFile {
                    peer_ip: Some(ip),
                    path: path.to_string_lossy().into_owned(),
                });
            }
        }
    }

    fn render_monitor_visualizer(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = self.palette;
        let hovering_file = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let frame = if hovering_file {
            theme::active_card_frame(&p)
        } else {
            theme::card_frame(&p)
        };

        let mut drop_move: Option<(ClientHandle, Position, String)> = None;

        frame.show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Spatial Monitor Map & Drop Zone")
                        .strong()
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let hint = if hovering_file {
                        "Release mouse to send file over encrypted mTLS!"
                    } else if self.dragging_peer.is_some() {
                        "Drop onto Left, Right, Top, or Bottom slot around THIS PC"
                    } else {
                        "Drag a peer monitor around THIS PC to move edges · Drop a file to send"
                    };
                    ui.label(RichText::new(hint).size(12.0).color(
                        if hovering_file || self.dragging_peer.is_some() {
                            p.accent_primary
                        } else {
                            p.text_muted
                        },
                    ));
                });
            });
            ui.add_space(6.0);

            let desired_size = Vec2::new(ui.available_width(), 204.0);
            let (rect, response) = ui.allocate_exact_size(desired_size, Sense::click_and_drag());
            let painter = ui.painter_at(rect);

            painter.rect(
                rect,
                CornerRadius::same(10),
                p.bg_terminal,
                Stroke::new(1.0_f32, p.border_subtle),
                StrokeKind::Inside,
            );

            let center = rect.center();
            let host_size = Vec2::new(168.0, 74.0);
            let host_rect = Rect::from_center_size(center, host_size);

            let slot_rect_for = |pos: Position| -> Rect {
                match pos {
                    Position::Left => Rect::from_center_size(
                        Pos2::new(host_rect.left() - 96.0, center.y),
                        Vec2::new(142.0, 62.0),
                    ),
                    Position::Right => Rect::from_center_size(
                        Pos2::new(host_rect.right() + 96.0, center.y),
                        Vec2::new(142.0, 62.0),
                    ),
                    Position::Top => Rect::from_center_size(
                        Pos2::new(center.x, host_rect.top() - 32.0),
                        Vec2::new(160.0, 42.0),
                    ),
                    Position::Bottom => Rect::from_center_size(
                        Pos2::new(center.x, host_rect.bottom() + 32.0),
                        Vec2::new(160.0, 42.0),
                    ),
                }
            };

            // Determine snap position from pointer relative to THIS PC center
            let snap_pos_from_pointer = |ptr: Pos2| -> Position {
                let dx = (ptr.x - center.x) / (host_size.x * 0.5).max(1.0);
                let dy = (ptr.y - center.y) / (host_size.y * 0.5).max(1.0);
                if dx.abs() >= dy.abs() {
                    if dx >= 0.0 {
                        Position::Right
                    } else {
                        Position::Left
                    }
                } else if dy >= 0.0 {
                    Position::Bottom
                } else {
                    Position::Top
                }
            };

            // Handle pointer drag start / update / release
            let pointer_pos = response.interact_pointer_pos();
            if response.drag_started() {
                if let Some(pos) = pointer_pos {
                    if let Some(hit) = self
                        .clients
                        .iter()
                        .find(|c| slot_rect_for(c.config.pos).contains(pos))
                    {
                        self.dragging_peer = Some((hit.handle, hit.config.pos));
                    }
                }
            }

            if let Some((drag_handle, ref mut snap_pos)) = self.dragging_peer {
                if let Some(pos) = pointer_pos {
                    *snap_pos = snap_pos_from_pointer(pos);
                }
                if response.drag_stopped() || !ctx.input(|i| i.pointer.any_down()) {
                    let final_pos = *snap_pos;
                    if let Some(row) = self.clients.iter().find(|c| c.handle == drag_handle) {
                        if row.config.pos != final_pos {
                            let (title, _) = row.display_labels();
                            drop_move = Some((drag_handle, final_pos, title));
                        }
                    }
                    self.dragging_peer = None;
                }
            }

            // Draw subtle 4-side drop slots when dragging (or faint guide slots at rest)
            let is_dragging = self.dragging_peer.is_some();
            for pos in [
                Position::Left,
                Position::Right,
                Position::Top,
                Position::Bottom,
            ] {
                let srect = slot_rect_for(pos);
                let is_snapped = self.dragging_peer.is_some_and(|(_, snap)| snap == pos);
                if is_dragging {
                    let fill = if is_snapped {
                        Color32::from_rgba_unmultiplied(
                            p.accent_primary.r(),
                            p.accent_primary.g(),
                            p.accent_primary.b(),
                            38,
                        )
                    } else {
                        Color32::from_rgba_unmultiplied(
                            p.border_subtle.r(),
                            p.border_subtle.g(),
                            p.border_subtle.b(),
                            35,
                        )
                    };
                    let stroke = if is_snapped {
                        Stroke::new(1.8_f32, p.accent_primary)
                    } else {
                        Stroke::new(1.0_f32, p.border_subtle)
                    };
                    painter.rect(
                        srect,
                        CornerRadius::same(8),
                        fill,
                        stroke,
                        StrokeKind::Inside,
                    );
                    painter.text(
                        srect.center(),
                        egui::Align2::CENTER_CENTER,
                        pos.to_string().to_uppercase(),
                        FontId::proportional(11.0),
                        if is_snapped {
                            p.accent_soft
                        } else {
                            p.text_muted
                        },
                    );
                }
            }

            // Draw host monitor (THIS PC)
            let host_stroke = if self.screen_lock {
                Stroke::new(2.0_f32, p.danger)
            } else {
                Stroke::new(1.7_f32, p.accent_primary)
            };
            painter.rect(
                host_rect,
                CornerRadius::same(8),
                p.bg_card_alt,
                host_stroke,
                StrokeKind::Inside,
            );

            painter.text(
                Pos2::new(host_rect.center().x, host_rect.center().y - 8.0),
                egui::Align2::CENTER_CENTER,
                &self.local_pc_name,
                FontId::proportional(13.0),
                p.text_primary,
            );
            let sub_host = if self.screen_lock {
                "THIS PC · LOCKED"
            } else {
                "THIS PC"
            };
            painter.text(
                Pos2::new(host_rect.center().x, host_rect.center().y + 10.0),
                egui::Align2::CENTER_CENTER,
                sub_host,
                FontId::proportional(10.5),
                if self.screen_lock {
                    p.danger
                } else {
                    p.text_muted
                },
            );

            // Visualize corner dead zones + active edge band on THIS PC
            let dz_frac = (self.dead_zone_px as f32 / 1080.0).clamp(0.0, 0.35);
            let start_frac = (self.range_start_pct as f32 / 100.0).max(dz_frac);
            let end_frac = (self.range_end_pct as f32 / 100.0).min(1.0 - dz_frac);

            for client in &self.clients {
                let being_dragged = self.dragging_peer.is_some_and(|(h, _)| h == client.handle);
                let pos = client.config.pos;
                let peer_rect = if being_dragged {
                    if let Some(ptr) = pointer_pos {
                        Rect::from_center_size(ptr, Vec2::new(142.0, 56.0))
                    } else {
                        slot_rect_for(pos)
                    }
                } else {
                    slot_rect_for(pos)
                };

                let hovered = pointer_pos.is_some_and(|pt| peer_rect.contains(pt));
                if hovered && !is_dragging {
                    ctx.set_cursor_icon(egui::CursorIcon::Grab);
                } else if is_dragging {
                    ctx.set_cursor_icon(egui::CursorIcon::Grabbing);
                }

                let fill = if being_dragged {
                    p.bg_active
                } else {
                    p.bg_card_alt
                };
                let stroke = if being_dragged {
                    Stroke::new(1.6_f32, p.accent_primary)
                } else {
                    Stroke::new(1.1_f32, p.border_subtle)
                };

                painter.rect(
                    peer_rect,
                    CornerRadius::same(8),
                    fill,
                    stroke,
                    StrokeKind::Inside,
                );

                // Subtle status dot inside the peer monitor card
                let dot_color = if client.state.alive {
                    p.ok
                } else if client.state.active {
                    p.warn
                } else {
                    p.text_muted
                };
                painter.circle_filled(
                    Pos2::new(peer_rect.left() + 10.0, peer_rect.top() + 10.0),
                    3.2,
                    dot_color,
                );

                let (title, sub) = client.display_labels();
                if let Some(sub_text) = sub {
                    painter.text(
                        Pos2::new(peer_rect.center().x, peer_rect.center().y - 7.0),
                        egui::Align2::CENTER_CENTER,
                        title,
                        FontId::proportional(12.0),
                        if client.state.active {
                            p.text_primary
                        } else {
                            p.text_muted
                        },
                    );
                    painter.text(
                        Pos2::new(peer_rect.center().x, peer_rect.center().y + 9.0),
                        egui::Align2::CENTER_CENTER,
                        sub_text,
                        FontId::proportional(10.0),
                        p.text_muted,
                    );
                } else {
                    painter.text(
                        peer_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        title,
                        FontId::proportional(12.0),
                        if client.state.active {
                            p.text_primary
                        } else {
                            p.text_muted
                        },
                    );
                }

                // Draw active edge band highlight on THIS PC
                if client.state.active
                    && !self.screen_lock
                    && start_frac < end_frac
                    && !being_dragged
                {
                    match pos {
                        Position::Left | Position::Right => {
                            let x = if pos == Position::Left {
                                host_rect.left()
                            } else {
                                host_rect.right()
                            };
                            let y0 = host_rect.top() + host_rect.height() * start_frac;
                            let y1 = host_rect.top() + host_rect.height() * end_frac;
                            painter.line_segment(
                                [Pos2::new(x, y0), Pos2::new(x, y1)],
                                Stroke::new(3.5_f32, p.ok),
                            );
                        }
                        Position::Top | Position::Bottom => {
                            let y = if pos == Position::Top {
                                host_rect.top()
                            } else {
                                host_rect.bottom()
                            };
                            let x0 = host_rect.left() + host_rect.width() * start_frac;
                            let x1 = host_rect.left() + host_rect.width() * end_frac;
                            painter.line_segment(
                                [Pos2::new(x0, y), Pos2::new(x1, y)],
                                Stroke::new(3.5_f32, p.ok),
                            );
                        }
                    }
                }
            }
        });

        if let Some((handle, new_pos, title)) = drop_move {
            self.send_req(FrontendRequest::UpdatePosition(handle, new_pos));
            self.push_toast(format!("Moved '{title}' to {new_pos} edge"), false);
        }
    }

    fn render_security_tab(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = self.palette;
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Local Device Identity (mTLS / DTLS)")
                    .strong()
                    .color(p.text_primary),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let fp_display = if self.local_fingerprint.is_empty() {
                    "loading...".to_owned()
                } else {
                    self.local_fingerprint.clone()
                };
                ui.add(
                    egui::Label::new(
                        RichText::new(&fp_display)
                            .monospace()
                            .size(12.0)
                            .color(p.info),
                    )
                    .wrap(),
                );
                if ui
                    .add_sized([64.0, 26.0], egui::Button::new("Copy"))
                    .clicked()
                    && !self.local_fingerprint.is_empty()
                {
                    ctx.copy_text(self.local_fingerprint.clone());
                    self.push_toast("Copied local fingerprint", false);
                }
            });

            ui.add_space(8.0);
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 28.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.label(
                        RichText::new("Listen Port (UDP + Clipboard mTLS TCP):")
                            .color(p.text_muted),
                    );
                    ui.add_sized(
                        [92.0, 28.0],
                        styled_input(&mut self.listen_port_buf, "4242"),
                    );
                    if ui
                        .add_sized([92.0, 28.0], egui::Button::new("Apply Port"))
                        .clicked()
                    {
                        if let Ok(port) = self.listen_port_buf.trim().parse::<u16>() {
                            self.send_req(FrontendRequest::ChangePort(port));
                            self.push_toast(format!("Requested port {port}"), false);
                        }
                    }
                },
            );
        });

        ui.add_space(6.0);

        if !self.pending_auths.is_empty() {
            theme::active_card_frame(&p).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("Pending Authorization Requests")
                        .strong()
                        .color(p.warn),
                );
                let mut approve: Option<(usize, String, String)> = None;
                let mut dismiss: Option<usize> = None;
                for (idx, req) in self.pending_auths.iter_mut().enumerate() {
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), 28.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.label(
                                RichText::new(&req.fingerprint)
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_primary),
                            );
                            ui.add_sized(
                                [180.0, 28.0],
                                styled_input(&mut req.label_buf, "Device label"),
                            );
                            if ui
                                .add_sized([86.0, 28.0], egui::Button::new("Authorize"))
                                .clicked()
                            {
                                let desc = if req.label_buf.trim().is_empty() {
                                    "Peer PC".to_owned()
                                } else {
                                    req.label_buf.trim().to_owned()
                                };
                                approve = Some((idx, desc, req.fingerprint.clone()));
                            }
                            if ui
                                .add_sized([76.0, 28.0], egui::Button::new("Dismiss"))
                                .clicked()
                            {
                                dismiss = Some(idx);
                            }
                        },
                    );
                }
                if let Some((idx, desc, fp)) = approve {
                    self.pending_auths.remove(idx);
                    self.send_req(FrontendRequest::AuthorizeKey(desc, fp));
                } else if let Some(idx) = dismiss {
                    self.pending_auths.remove(idx);
                }
            });
            ui.add_space(6.0);
        }

        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(format!(
                    "Authorized Peer Certificates ({})",
                    self.authorized_keys.len()
                ))
                .strong()
                .color(p.text_primary),
            );
            ui.add_space(4.0);
            if self.authorized_keys.is_empty() {
                ui.label(
                    RichText::new("No authorized peer certificates yet.")
                        .size(12.5)
                        .color(p.text_muted),
                );
            } else {
                let mut to_remove: Option<String> = None;
                let keys: Vec<(String, String)> = self
                    .authorized_keys
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (fp, desc) in keys {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&desc).strong().color(p.text_primary));
                        ui.label(
                            RichText::new(&fp)
                                .monospace()
                                .size(11.5)
                                .color(p.text_muted),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add_sized(
                                    [72.0, 26.0],
                                    egui::Button::new(RichText::new("Revoke").color(p.danger)),
                                )
                                .clicked()
                            {
                                to_remove = Some(fp.clone());
                            }
                        });
                    });
                }
                if let Some(fp) = to_remove {
                    self.send_req(FrontendRequest::RemoveAuthorizedKey(fp));
                }
            }
        });
    }

    fn render_settings_tab(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = self.palette;

        // Appearance / Color Theme
        let mut next_theme: Option<ThemePreset> = None;
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Appearance & Color Theme")
                    .strong()
                    .color(p.text_primary),
            );
            ui.add_space(4.0);
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 28.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    field_label(ui, 148.0, "Color Theme:", &p);
                    let mut selected = self.theme_preset;
                    egui::ComboBox::from_id_salt("settings_theme_combo")
                        .selected_text(selected.label())
                        .width(260.0)
                        .show_ui(ui, |ui| {
                            for &preset in ThemePreset::ALL {
                                if ui
                                    .selectable_value(&mut selected, preset, preset.label())
                                    .clicked()
                                {
                                    next_theme = Some(preset);
                                }
                            }
                        });
                },
            );
        });
        if let Some(preset) = next_theme {
            self.set_theme(ctx, preset, true);
        }

        ui.add_space(6.0);

        // Screen Lock & Hotkey
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Screen Lock (Game Mode) & Global Hotkey")
                    .strong()
                    .color(p.text_primary),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let mut locked = self.screen_lock;
                if ui
                    .checkbox(
                        &mut locked,
                        "Lock cursor to this PC (disable edge switching)",
                    )
                    .changed()
                {
                    self.toggle_screen_lock();
                }
            });
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 28.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    field_label(ui, 148.0, "Global Toggle Hotkey:", &p);
                    let mut selected = self.hotkey_preset;
                    egui::ComboBox::from_id_salt("lock_hotkey_combo")
                        .selected_text(selected.label())
                        .width(260.0)
                        .show_ui(ui, |ui| {
                            for &preset in HotkeyPreset::ALL {
                                if ui
                                    .selectable_value(&mut selected, preset, preset.label())
                                    .clicked()
                                {
                                    self.hotkey_preset = selected;
                                    self.tray.set_hotkey(selected);
                                    self.persist_ui_prefs();
                                    self.push_toast(
                                        format!("Lock hotkey set to: {}", selected.label()),
                                        false,
                                    );
                                }
                            }
                        });
                },
            );
        });

        ui.add_space(6.0);

        // Corner Dead Zones & Edge Alignment
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Corner Dead Zones & Monitor Edge Alignment")
                    .strong()
                    .color(p.text_primary),
            );
            ui.label(
                RichText::new(
                    "Ignore corners (e.g., maximized window close button & Windows tray) and tune the active trigger band.",
                )
                .size(12.0)
                .color(p.text_muted),
            );
            ui.add_space(6.0);

            let mut changed = false;
            egui::Grid::new("edge_settings_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    field_label(ui, 148.0, "Corner Dead Zone", &p);
                    changed |= ui
                        .add(egui::Slider::new(&mut self.dead_zone_px, 0..=160).suffix(" px"))
                        .changed();
                    ui.end_row();

                    field_label(ui, 148.0, "Active Range Start", &p);
                    changed |= ui
                        .add(egui::Slider::new(&mut self.range_start_pct, 0..=90).suffix("%"))
                        .changed();
                    ui.end_row();

                    field_label(ui, 148.0, "Active Range End", &p);
                    changed |= ui
                        .add(egui::Slider::new(&mut self.range_end_pct, 10..=100).suffix("%"))
                        .changed();
                    ui.end_row();
                });

            if self.range_start_pct >= self.range_end_pct {
                self.range_end_pct = (self.range_start_pct + 10).min(100);
            }

            if changed {
                self.send_req(FrontendRequest::SetEdgeConfig {
                    dead_zone_px: self.dead_zone_px,
                    range_start_pct: self.range_start_pct,
                    range_end_pct: self.range_end_pct,
                });
            }
        });

        ui.add_space(6.0);

        // Clipboard & Image Sync
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Encrypted Clipboard & Screenshot Sync")
                    .strong()
                    .color(p.text_primary),
            );
            ui.add_space(4.0);
            let mut cb_changed = false;
            cb_changed |= ui
                .checkbox(
                    &mut self.clipboard_enabled,
                    "Enable bidirectional text clipboard sync",
                )
                .changed();
            cb_changed |= ui
                .checkbox(
                    &mut self.clipboard_images_enabled,
                    "Sync screenshots & PNG images (up to 16 MB over mTLS)",
                )
                .changed();
            if cb_changed {
                self.send_req(FrontendRequest::SetClipboardConfig {
                    enabled: self.clipboard_enabled,
                    images_enabled: self.clipboard_images_enabled,
                });
            }
        });

        ui.add_space(6.0);

        // Windows Tray & Auto-start
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Windows System Tray & Startup")
                    .strong()
                    .color(p.text_primary),
            );
            ui.add_space(4.0);
            if ui
                .checkbox(
                    &mut self.close_to_tray,
                    "Close button hides Lan Mouse to the System Tray (keep daemon running)",
                )
                .changed()
            {
                self.persist_ui_prefs();
            }
            if ui
                .checkbox(
                    &mut self.start_minimized,
                    "Always start minimized to System Tray",
                )
                .changed()
            {
                self.persist_ui_prefs();
            }
            if ui
                .checkbox(
                    &mut self.autostart_windows,
                    "Start with Windows (minimized to tray)",
                )
                .changed()
            {
                match set_autostart_enabled(self.autostart_windows) {
                    Ok(()) => self.push_toast(
                        if self.autostart_windows {
                            "Enabled Windows startup (minimized)"
                        } else {
                            "Disabled Windows startup"
                        },
                        false,
                    ),
                    Err(e) => {
                        self.autostart_windows = !self.autostart_windows;
                        self.push_toast(format!("Startup setting failed: {e}"), true);
                    }
                }
            }
        });
    }

    fn render_logs_tab(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let p = self.palette;
        theme::card_frame(&p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 28.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.style_mut().spacing.item_spacing.x = 8.0;
                    ui.label(RichText::new("Filter:").color(p.text_muted));
                    for (f, label) in [
                        (LogFilter::All, "All"),
                        (LogFilter::InfoPlus, "Info+"),
                        (LogFilter::WarnPlus, "Warn+"),
                        (LogFilter::ErrorOnly, "Errors"),
                    ] {
                        let selected = self.log_filter == f;
                        let btn =
                            egui::Button::new(RichText::new(label).size(12.5).color(if selected {
                                p.accent_soft
                            } else {
                                p.text_primary
                            }))
                            .fill(if selected {
                                p.bg_tab_selected
                            } else {
                                p.bg_card_alt
                            })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if selected {
                                    p.accent_primary
                                } else {
                                    p.border_subtle
                                },
                            ))
                            .corner_radius(CornerRadius::same(8));
                        if ui.add_sized([56.0, 28.0], btn).clicked() {
                            self.log_filter = f;
                        }
                    }

                    ui.add_sized(
                        [200.0, 28.0],
                        styled_input(&mut self.log_search, "Search logs..."),
                    );

                    ui.checkbox(&mut self.log_autoscroll, "Auto-scroll");

                    if ui
                        .add_sized([78.0, 28.0], egui::Button::new("Copy All"))
                        .clicked()
                    {
                        let entries = self.log_buffer.snapshot();
                        let text = entries
                            .iter()
                            .map(|e| {
                                format!(
                                    "[{}] {:5} [{}] {}",
                                    e.timestamp, e.level, e.target, e.message
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        ctx.copy_text(text);
                        self.push_toast("Copied terminal logs to clipboard", false);
                    }

                    if ui
                        .add_sized([60.0, 28.0], egui::Button::new("Clear"))
                        .clicked()
                    {
                        self.log_buffer.clear();
                    }
                },
            );
        });

        ui.add_space(6.0);

        let entries = self.log_buffer.snapshot();
        let needle = self.log_search.trim().to_ascii_lowercase();

        egui::Frame::new()
            .fill(p.bg_terminal)
            .stroke(Stroke::new(1.0_f32, p.border_subtle))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(self.log_autoscroll)
                    .show(ui, |ui| {
                        for entry in entries {
                            let level_ok = match self.log_filter {
                                LogFilter::All => true,
                                LogFilter::InfoPlus => entry.level <= Level::Info,
                                LogFilter::WarnPlus => entry.level <= Level::Warn,
                                LogFilter::ErrorOnly => entry.level == Level::Error,
                            };
                            if !level_ok {
                                continue;
                            }
                            if !needle.is_empty()
                                && !entry.message.to_ascii_lowercase().contains(&needle)
                                && !entry.target.to_ascii_lowercase().contains(&needle)
                            {
                                continue;
                            }

                            let level_color = match entry.level {
                                Level::Error => p.danger,
                                Level::Warn => p.warn,
                                Level::Info => p.ok,
                                Level::Debug => p.info,
                                Level::Trace => p.text_muted,
                            };

                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    RichText::new(format!("[{}]", entry.timestamp))
                                        .monospace()
                                        .size(12.0)
                                        .color(p.text_muted),
                                );
                                ui.label(
                                    RichText::new(format!("{:<5}", entry.level))
                                        .monospace()
                                        .size(12.0)
                                        .strong()
                                        .color(level_color),
                                );
                                ui.label(
                                    RichText::new(&entry.target)
                                        .monospace()
                                        .size(12.0)
                                        .color(p.accent_secondary),
                                );
                                ui.label(
                                    RichText::new(&entry.message)
                                        .monospace()
                                        .size(12.0)
                                        .color(p.text_primary),
                                );
                            });
                        }
                    });
            });
    }

    fn render_toasts(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        self.toasts.retain(|t| t.expires_at > now);
        if self.toasts.is_empty() {
            return;
        }

        let p = self.palette;
        egui::Area::new(egui::Id::new("toast_overlay"))
            .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-16.0, -16.0))
            .show(ctx, |ui| {
                ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
                    for toast in self.toasts.iter().rev() {
                        let stroke = if toast.is_error {
                            Stroke::new(1.2_f32, p.danger)
                        } else {
                            Stroke::new(1.2_f32, p.accent_primary)
                        };
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(
                                p.bg_card.r(),
                                p.bg_card.g(),
                                p.bg_card.b(),
                                242,
                            ))
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.label(RichText::new(&toast.message).size(12.5).color(
                                    if toast.is_error {
                                        p.danger
                                    } else {
                                        p.text_primary
                                    },
                                ));
                            });
                    }
                });
            });
    }
}

impl eframe::App for LanMouseApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.chrome_applied {
            self.chrome_applied = true;
            crate::apply_windows_chrome(self.palette.bg_void);
        }

        if self.pending_focus {
            self.pending_focus = false;
            ctx.send_viewport_cmd(ViewportCommand::Focus);
        }

        // Hide after eframe's first-frame post_rendering() unconditionally shows the window.
        if self.start_minimized && self.startup_frames < 2 {
            if self.startup_frames == 0 {
                self.startup_frames = 1;
                ctx.request_repaint();
            } else {
                self.startup_frames = 2;
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            }
        }

        // Intercept close -> minimize to tray if enabled
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting && self.close_to_tray {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }

        // Handle drag-and-drop file transfers anywhere on the window
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            if let Some(path) = file.path {
                self.send_req(FrontendRequest::SendFile {
                    peer_ip: None,
                    path: path.to_string_lossy().into_owned(),
                });
            }
        }

        self.drain_events(ctx);

        // Repaint faster while actively dragging a monitor box
        let cadence = if self.dragging_peer.is_some() {
            Duration::from_millis(16)
        } else {
            Duration::from_millis(250)
        };
        ctx.request_repaint_after(cadence);

        let bg_void = self.palette.bg_void;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(bg_void).inner_margin(14.0))
            .show(ctx, |ui| {
                self.render_header(ui, ctx);
                ui.add_space(10.0);

                match self.tab {
                    Tab::Devices => {
                        ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.render_devices_tab(ui, ctx));
                    }
                    Tab::Security => {
                        ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.render_security_tab(ui, ctx));
                    }
                    Tab::Settings => {
                        ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| self.render_settings_tab(ui, ctx));
                    }
                    Tab::Logs => {
                        self.render_logs_tab(ui, ctx);
                    }
                }
            });

        self.render_toasts(ctx);
    }
}

fn styled_input<'a>(buf: &'a mut String, hint: &str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(buf)
        .margin(egui::Margin::symmetric(10, 6))
        .vertical_align(Align::Center)
        .hint_text(hint)
}

fn field_label(ui: &mut Ui, width: f32, text: &str, p: &Palette) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 28.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.label(RichText::new(text).color(p.text_muted).size(12.5));
        },
    );
}

fn status_dot_badge(ui: &mut Ui, text: &str, dot_color: Color32, p: &Palette) {
    egui::Frame::new()
        .fill(p.bg_card_alt)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter()
                    .circle_filled(dot_rect.center(), 3.2, dot_color);
                ui.label(RichText::new(text).size(11.5).color(p.text_primary));
            });
        });
}
