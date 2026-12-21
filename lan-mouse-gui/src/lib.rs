mod app;
pub mod log_buffer;
mod theme;
mod tray;

use std::{sync::mpsc, thread};

pub use app::GuiOptions;
use app::LanMouseApp;
pub use log_buffer::LogBuffer;
pub use tray::signal_existing_instance;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuiError {
    #[error("failed to connect to lan-mouse daemon: {0}")]
    IpcConnect(#[from] lan_mouse_ipc::ConnectionError),
    #[error("eframe error: {0}")]
    Eframe(#[from] eframe::Error),
}

pub fn run(opts: GuiOptions) -> Result<(), GuiError> {
    let (mut frontend_rx, frontend_tx) = lan_mouse_ipc::connect()?;
    let (event_tx, event_rx) = mpsc::channel();

    thread::Builder::new()
        .name("ipc-reader".into())
        .spawn(move || {
            while let Some(res) = frontend_rx.next_event() {
                match res {
                    Ok(ev) => {
                        if event_tx.send(ev).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        log::error!("IPC read error: {e}");
                        break;
                    }
                }
            }
        })
        .expect("spawn ipc-reader");

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Lan Mouse")
            .with_inner_size([1000.0, 760.0])
            .with_min_inner_size([760.0, 560.0])
            .with_visible(!opts.start_minimized)
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "Lan Mouse",
        native_options,
        Box::new(move |cc| Ok(Box::new(LanMouseApp::new(cc, opts, frontend_tx, event_rx)))),
    )?;

    Ok(())
}

#[cfg(windows)]
pub(crate) fn apply_windows_chrome(bg: egui::Color32) {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::Graphics::Dwm::{
        DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DwmSetWindowAttribute,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, GetSystemMetrics, GetWindowTextW, ICON_BIG, ICON_SMALL, IMAGE_ICON,
        LR_DEFAULTCOLOR, LoadImageW, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, SendMessageW,
        WM_SETICON,
    };
    use windows::core::{BOOL, PCWSTR};

    struct ChromePayload {
        big_icon: isize,
        small_icon: isize,
        colorref: u32,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let mut title_buf = [0u16; 64];
        let title_len = GetWindowTextW(hwnd, &mut title_buf);
        if title_len > 0 {
            let title = String::from_utf16_lossy(&title_buf[..title_len as usize]);
            if title == "Lan Mouse" {
                crate::tray::set_main_hwnd(hwnd.0 as isize);
            }
        }

        let payload = &*(lparam.0 as *const ChromePayload);
        if payload.big_icon != 0 {
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_BIG as usize)),
                Some(LPARAM(payload.big_icon)),
            );
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_SMALL as usize)),
                Some(LPARAM(payload.small_icon)),
            );
        }

        let dark: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&payload.colorref as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&payload.colorref as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );

        BOOL(1)
    }

    unsafe {
        let (big_icon, small_icon) = if let Ok(hmod) = GetModuleHandleW(None) {
            let res_id = PCWSTR(std::ptr::without_provenance::<u16>(1));
            let big = LoadImageW(
                Some(hmod.into()),
                res_id,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXICON).max(32),
                GetSystemMetrics(SM_CYICON).max(32),
                LR_DEFAULTCOLOR,
            )
            .map(|h| h.0 as isize)
            .unwrap_or(0);
            let small = LoadImageW(
                Some(hmod.into()),
                res_id,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON).max(16),
                GetSystemMetrics(SM_CYSMICON).max(16),
                LR_DEFAULTCOLOR,
            )
            .map(|h| h.0 as isize)
            .unwrap_or(big);
            (big, small)
        } else {
            (0, 0)
        };

        // COLORREF is 0x00BBGGRR
        let colorref: u32 = ((bg.b() as u32) << 16) | ((bg.g() as u32) << 8) | (bg.r() as u32);
        let payload = ChromePayload {
            big_icon,
            small_icon,
            colorref,
        };
        let _ = EnumThreadWindows(
            GetCurrentThreadId(),
            Some(enum_proc),
            LPARAM(&payload as *const ChromePayload as isize),
        );
    }
}

#[cfg(not(windows))]
pub(crate) fn apply_windows_chrome(_bg: egui::Color32) {}
