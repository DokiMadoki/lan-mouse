use std::sync::OnceLock;

use gtk::prelude::WidgetExt;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumThreadWindows, GetSystemMetrics, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR,
    LoadImageW, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, SendMessageW, WM_SETICON,
};
use windows::core::{BOOL, PCWSTR};

struct IconHandles {
    big: isize,
    small: isize,
}

static ICON_HANDLES: OnceLock<Option<IconHandles>> = OnceLock::new();

fn load_icon_handles() -> Option<&'static IconHandles> {
    ICON_HANDLES
        .get_or_init(|| unsafe {
            let hmodule = match GetModuleHandleW(None) {
                Ok(h) => h,
                Err(e) => {
                    log::debug!("GetModuleHandleW failed: {e}");
                    return None;
                }
            };
            let hinst = Some(hmodule.into());
            // Resource ID "1" embedded by root build.rs via winresource
            let res_id = PCWSTR(1usize as *const u16);

            let big_cx = GetSystemMetrics(SM_CXICON).max(32);
            let big_cy = GetSystemMetrics(SM_CYICON).max(32);
            let small_cx = GetSystemMetrics(SM_CXSMICON).max(16);
            let small_cy = GetSystemMetrics(SM_CYSMICON).max(16);

            let big = match LoadImageW(hinst, res_id, IMAGE_ICON, big_cx, big_cy, LR_DEFAULTCOLOR) {
                Ok(h) => h.0 as isize,
                Err(e) => {
                    log::debug!("LoadImageW big icon failed: {e}");
                    return None;
                }
            };
            let small = match LoadImageW(
                hinst,
                res_id,
                IMAGE_ICON,
                small_cx,
                small_cy,
                LR_DEFAULTCOLOR,
            ) {
                Ok(h) => h.0 as isize,
                Err(e) => {
                    log::debug!("LoadImageW small icon failed: {e}");
                    big
                }
            };
            Some(IconHandles { big, small })
        })
        .as_ref()
}

unsafe extern "system" fn enum_thread_window_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let handles = &*(lparam.0 as *const IconHandles);
    let _ = SendMessageW(
        hwnd,
        WM_SETICON,
        Some(WPARAM(ICON_BIG as usize)),
        Some(LPARAM(handles.big)),
    );
    let _ = SendMessageW(
        hwnd,
        WM_SETICON,
        Some(WPARAM(ICON_SMALL as usize)),
        Some(LPARAM(handles.small)),
    );
    BOOL(1)
}

fn apply_to_current_thread_windows() {
    let Some(handles) = load_icon_handles() else {
        return;
    };
    unsafe {
        let tid = GetCurrentThreadId();
        let lparam = LPARAM(handles as *const IconHandles as isize);
        let _ = EnumThreadWindows(tid, Some(enum_thread_window_proc), lparam);
    }
}

pub fn setup(window: &impl WidgetExt) {
    window.connect_map(|_| apply_to_current_thread_windows());
}
