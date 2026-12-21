// Tray icon & Windows startup integration

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug)]
pub enum TrayAction {
    Open,
    ToggleScreenLock,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotkeyPreset {
    Disabled,
    ScrollLock,
    Pause,
    CtrlAltL,
    CtrlShiftL,
    F12,
}

impl HotkeyPreset {
    pub const ALL: &'static [HotkeyPreset] = &[
        HotkeyPreset::Disabled,
        HotkeyPreset::ScrollLock,
        HotkeyPreset::Pause,
        HotkeyPreset::CtrlAltL,
        HotkeyPreset::CtrlShiftL,
        HotkeyPreset::F12,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled (UI / Tray toggle only)",
            Self::ScrollLock => "Scroll Lock",
            Self::Pause => "Pause / Break",
            Self::CtrlAltL => "Ctrl + Alt + L",
            Self::CtrlShiftL => "Ctrl + Shift + L",
            Self::F12 => "F12",
        }
    }

    pub fn as_config_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ScrollLock => "scroll_lock",
            Self::Pause => "pause",
            Self::CtrlAltL => "ctrl_alt_l",
            Self::CtrlShiftL => "ctrl_shift_l",
            Self::F12 => "f12",
        }
    }

    pub fn from_config_str(s: Option<&str>) -> Self {
        match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("scroll_lock") | Some("scrolllock") => Self::ScrollLock,
            Some("pause") => Self::Pause,
            Some("ctrl_alt_l") => Self::CtrlAltL,
            Some("ctrl_shift_l") => Self::CtrlShiftL,
            Some("f12") => Self::F12,
            _ => Self::Disabled,
        }
    }
}

#[cfg(windows)]
mod win {
    use super::{HotkeyPreset, TrayAction};
    use std::{
        ptr::addr_of_mut,
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc::Sender,
        },
        thread,
    };
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey,
        UnregisterHotKey, VK_F12, VK_PAUSE, VK_SCROLL,
    };
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, BringWindowToTop, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyMenu, DestroyWindow, DispatchMessageW, EnumWindows, GetClassNameW, GetCursorPos,
        GetMessageW, GetWindowTextW, GetWindowThreadProcessId, HICON, IMAGE_ICON, IsIconic,
        IsWindow, LR_DEFAULTCOLOR, LoadImageW, MF_CHECKED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED,
        MSG, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SW_RESTORE,
        SW_SHOW, SetForegroundWindow, SetMenuDefaultItem, ShowWindow, TPM_BOTTOMALIGN,
        TPM_LEFTALIGN, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WINDOW_STYLE,
        WM_COMMAND, WM_DESTROY, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
        WM_USER, WNDCLASSW,
    };
    use windows::core::{BOOL, PCWSTR, w};

    const WM_TRAY_ICON: u32 = WM_USER + 42;
    const WM_APP_UPDATE_LOCK: u32 = WM_USER + 43;
    const WM_APP_SET_HOTKEY: u32 = WM_USER + 44;
    const WM_APP_QUIT: u32 = WM_USER + 45;
    const WM_APP_OPEN: u32 = WM_USER + 46;

    const MENU_OPEN: usize = 1001;
    const MENU_TOGGLE_LOCK: usize = 1002;
    const MENU_QUIT: usize = 1003;
    const HOTKEY_ID: i32 = 1;

    static SCREEN_LOCKED: AtomicBool = AtomicBool::new(false);
    static TRAY_TX: Mutex<Option<Sender<TrayAction>>> = Mutex::new(None);
    static REPAINT_CTX: Mutex<Option<egui::Context>> = Mutex::new(None);
    static MAIN_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
    static WM_TASKBAR_CREATED: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(0);

    pub fn set_main_hwnd(hwnd: isize) {
        if hwnd != 0 {
            MAIN_HWND.store(hwnd, Ordering::Relaxed);
        }
    }

    pub fn signal_existing_instance() -> bool {
        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let found = &mut *(lparam.0 as *mut HWND);
            let mut buf = [0u16; 64];
            let len = GetClassNameW(hwnd, &mut buf);
            if len > 0 {
                let cls = String::from_utf16_lossy(&buf[..len as usize]);
                if cls == "LanMouseTrayWindowClass" {
                    *found = hwnd;
                    return BOOL(0);
                }
            }
            BOOL(1)
        }

        unsafe {
            let mut found = HWND::default();
            let _ = EnumWindows(
                Some(enum_proc),
                LPARAM(&mut found as *mut HWND as isize),
            );
            if found.0.is_null() {
                return false;
            }
            PostMessageW(Some(found), WM_APP_OPEN, WPARAM(0), LPARAM(0)).is_ok()
        }
    }

    fn find_main_window_for_current_pid() -> Option<HWND> {
        struct SearchState {
            pid: u32,
            found: HWND,
        }

        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let state = &mut *(lparam.0 as *mut SearchState);
            let mut win_pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
            if win_pid == state.pid {
                let mut buf = [0u16; 64];
                let len = GetWindowTextW(hwnd, &mut buf);
                if len > 0 {
                    let title = String::from_utf16_lossy(&buf[..len as usize]);
                    if title == "Lan Mouse" {
                        state.found = hwnd;
                        return BOOL(0);
                    }
                }
            }
            BOOL(1)
        }

        unsafe {
            let mut state = SearchState {
                pid: GetCurrentProcessId(),
                found: HWND::default(),
            };
            let _ = EnumWindows(
                Some(enum_proc),
                LPARAM(&mut state as *mut SearchState as isize),
            );
            if state.found.0.is_null() {
                None
            } else {
                Some(state.found)
            }
        }
    }

    fn show_main_window() {
        unsafe {
            let mut hwnd = HWND(MAIN_HWND.load(Ordering::Relaxed) as *mut _);
            if hwnd.0.is_null() || !IsWindow(Some(hwnd)).as_bool() {
                if let Some(found) = find_main_window_for_current_pid() {
                    hwnd = found;
                    MAIN_HWND.store(hwnd.0 as isize, Ordering::Relaxed);
                } else {
                    return;
                }
            }
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            } else {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
        }
    }

    pub struct TrayController {
        hwnd: isize,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl TrayController {
        pub fn start(
            tx: Sender<TrayAction>,
            ctx: egui::Context,
            initial_locked: bool,
            initial_hotkey: HotkeyPreset,
        ) -> Self {
            SCREEN_LOCKED.store(initial_locked, Ordering::Relaxed);
            *TRAY_TX.lock().unwrap() = Some(tx);
            *REPAINT_CTX.lock().unwrap() = Some(ctx);

            let ready = Arc::new((Condvar::new(), Mutex::new(None::<isize>)));
            let ready_clone = Arc::clone(&ready);
            let thread = thread::Builder::new()
                .name("win32-tray".into())
                .spawn(move || run_tray_thread(ready_clone, initial_hotkey))
                .expect("spawn tray thread");

            let (cnd, mtx) = &*ready;
            let mut guard = mtx.lock().unwrap();
            while guard.is_none() {
                guard = cnd.wait(guard).unwrap();
            }
            let hwnd = guard.unwrap_or(0);
            Self {
                hwnd,
                thread: Some(thread),
            }
        }

        pub fn set_screen_locked(&self, locked: bool) {
            SCREEN_LOCKED.store(locked, Ordering::Relaxed);
            if self.hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(self.hwnd as *mut _)),
                        WM_APP_UPDATE_LOCK,
                        WPARAM(if locked { 1 } else { 0 }),
                        LPARAM(0),
                    );
                }
            }
        }

        pub fn set_hotkey(&self, preset: HotkeyPreset) {
            if self.hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(self.hwnd as *mut _)),
                        WM_APP_SET_HOTKEY,
                        WPARAM(preset_to_id(preset)),
                        LPARAM(0),
                    );
                }
            }
        }
    }

    impl Drop for TrayController {
        fn drop(&mut self) {
            if self.hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(self.hwnd as *mut _)),
                        WM_APP_QUIT,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    fn preset_to_id(p: HotkeyPreset) -> usize {
        match p {
            HotkeyPreset::Disabled => 0,
            HotkeyPreset::ScrollLock => 1,
            HotkeyPreset::Pause => 2,
            HotkeyPreset::CtrlAltL => 3,
            HotkeyPreset::CtrlShiftL => 4,
            HotkeyPreset::F12 => 5,
        }
    }

    fn id_to_preset(id: usize) -> HotkeyPreset {
        match id {
            1 => HotkeyPreset::ScrollLock,
            2 => HotkeyPreset::Pause,
            3 => HotkeyPreset::CtrlAltL,
            4 => HotkeyPreset::CtrlShiftL,
            5 => HotkeyPreset::F12,
            _ => HotkeyPreset::Disabled,
        }
    }

    fn apply_hotkey(hwnd: HWND, preset: HotkeyPreset) {
        unsafe {
            let _ = UnregisterHotKey(Some(hwnd), HOTKEY_ID);
            let (mods, vk): (HOT_KEY_MODIFIERS, u32) = match preset {
                HotkeyPreset::Disabled => return,
                HotkeyPreset::ScrollLock => (MOD_NOREPEAT, VK_SCROLL.0 as u32),
                HotkeyPreset::Pause => (MOD_NOREPEAT, VK_PAUSE.0 as u32),
                HotkeyPreset::CtrlAltL => (MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, b'L' as u32),
                HotkeyPreset::CtrlShiftL => (MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, b'L' as u32),
                HotkeyPreset::F12 => (MOD_NOREPEAT, VK_F12.0 as u32),
            };
            if let Err(e) = RegisterHotKey(Some(hwnd), HOTKEY_ID, mods, vk) {
                log::warn!("failed to register lock hotkey {:?}: {e}", preset);
            } else {
                log::info!("registered global lock hotkey: {}", preset.label());
            }
        }
    }

    fn emit_action(action: TrayAction) {
        if let Some(tx) = TRAY_TX.lock().unwrap().as_ref() {
            let _ = tx.send(action);
        }
        if let Some(ctx) = REPAINT_CTX.lock().unwrap().as_ref() {
            ctx.request_repaint();
        }
    }

    fn encode_tip(tip: &str) -> [u16; 128] {
        let mut buf = [0u16; 128];
        for (i, ch) in tip.encode_utf16().take(127).enumerate() {
            buf[i] = ch;
        }
        buf
    }

    fn load_app_icon() -> HICON {
        unsafe {
            let Ok(hmod) = GetModuleHandleW(None) else {
                return HICON::default();
            };
            let res_id = PCWSTR(std::ptr::without_provenance::<u16>(1));
            LoadImageW(
                Some(hmod.into()),
                res_id,
                IMAGE_ICON,
                32,
                32,
                LR_DEFAULTCOLOR,
            )
            .map(|h| HICON(h.0))
            .unwrap_or_default()
        }
    }

    fn build_nid(hwnd: HWND, hicon: HICON, locked: bool) -> NOTIFYICONDATAW {
        let tip = if locked {
            "Lan Mouse — Screen Locked (Game Mode)"
        } else {
            "Lan Mouse — Active"
        };
        NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY_ICON,
            hIcon: hicon,
            szTip: encode_tip(tip),
            ..Default::default()
        }
    }

    static mut TRAY_ICON_HANDLE: isize = 0;

    fn run_tray_thread(ready: Arc<(Condvar, Mutex<Option<isize>>)>, initial_hotkey: HotkeyPreset) {
        unsafe {
            let hmod = GetModuleHandleW(None).unwrap();
            let hinst = hmod.into();
            let class_name = w!("LanMouseTrayWindowClass");
            let wnd_class = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name,
                ..Default::default()
            };
            let _ = RegisterClassW(&wnd_class);

            let hwnd = CreateWindowExW(
                Default::default(),
                class_name,
                w!("Lan Mouse Tray"),
                WINDOW_STYLE::default(),
                0,
                0,
                0,
                0,
                None,
                None,
                Some(hinst),
                None,
            )
            .unwrap_or_default();

            let hicon = load_app_icon();
            TRAY_ICON_HANDLE = hicon.0 as isize;

            if !hwnd.0.is_null() {
                let tb_msg = RegisterWindowMessageW(w!("TaskbarCreated"));
                WM_TASKBAR_CREATED.store(tb_msg, Ordering::Relaxed);

                let nid = build_nid(hwnd, hicon, SCREEN_LOCKED.load(Ordering::Relaxed));
                if !Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
                    log::warn!("Shell_NotifyIconW(NIM_ADD) failed");
                }
                apply_hotkey(hwnd, initial_hotkey);
            }

            {
                let (cnd, mtx) = &*ready;
                *mtx.lock().unwrap() = Some(hwnd.0 as isize);
                cnd.notify_one();
            }

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(addr_of_mut!(msg), None, 0, 0).0 > 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if !hwnd.0.is_null() {
                let _ = UnregisterHotKey(Some(hwnd), HOTKEY_ID);
                let nid = build_nid(hwnd, hicon, false);
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_ICON => {
                let mouse_msg = lparam.0 as u32;
                if mouse_msg == WM_LBUTTONUP || mouse_msg == WM_LBUTTONDBLCLK {
                    show_main_window();
                    emit_action(TrayAction::Open);
                } else if mouse_msg == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let cmd = wparam.0 & 0xffff;
                match cmd {
                    MENU_OPEN => {
                        show_main_window();
                        emit_action(TrayAction::Open);
                    }
                    MENU_TOGGLE_LOCK => emit_action(TrayAction::ToggleScreenLock),
                    MENU_QUIT => emit_action(TrayAction::Quit),
                    _ => {}
                }
                LRESULT(0)
            }
            WM_APP_OPEN => {
                show_main_window();
                emit_action(TrayAction::Open);
                LRESULT(0)
            }
            WM_HOTKEY => {
                if wparam.0 as i32 == HOTKEY_ID {
                    emit_action(TrayAction::ToggleScreenLock);
                }
                LRESULT(0)
            }
            WM_APP_UPDATE_LOCK => {
                let locked = wparam.0 != 0;
                let hicon = HICON(TRAY_ICON_HANDLE as *mut _);
                let nid = build_nid(hwnd, hicon, locked);
                let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                LRESULT(0)
            }
            WM_APP_SET_HOTKEY => {
                apply_hotkey(hwnd, id_to_preset(wparam.0));
                LRESULT(0)
            }
            WM_APP_QUIT => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => {
                let tb_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
                if tb_msg != 0 && msg == tb_msg {
                    let hicon = HICON(TRAY_ICON_HANDLE as *mut _);
                    let nid = build_nid(hwnd, hicon, SCREEN_LOCKED.load(Ordering::Relaxed));
                    let _ = Shell_NotifyIconW(NIM_ADD, &nid);
                    return LRESULT(0);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
        }
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let Ok(hmenu) = CreatePopupMenu() else {
            return;
        };
        let lock_flags = if SCREEN_LOCKED.load(Ordering::Relaxed) {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING | MF_UNCHECKED
        };
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_OPEN, w!("Open Lan Mouse"));
        let _ = AppendMenuW(
            hmenu,
            lock_flags,
            MENU_TOGGLE_LOCK,
            w!("Screen Lock (Game Mode)"),
        );
        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, None);
        let _ = AppendMenuW(hmenu, MF_STRING, MENU_QUIT, w!("Quit Lan Mouse"));
        let _ = SetMenuDefaultItem(hmenu, MENU_OPEN as u32, 0);

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            Some(0),
            hwnd,
            None,
        );
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(hmenu);
    }

    const RUN_KEY: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    const VALUE_NAME: PCWSTR = w!("LanMouse");

    pub fn is_autostart_enabled() -> bool {
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY, Some(0), KEY_READ, &mut hkey).is_err() {
                return false;
            }
            let exists = RegQueryValueExW(hkey, VALUE_NAME, None, None, None, None).is_ok();
            let _ = RegCloseKey(hkey);
            exists
        }
    }

    pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
        unsafe {
            let mut hkey = HKEY::default();
            RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY, Some(0), KEY_WRITE, &mut hkey)
                .ok()
                .map_err(|e| format!("RegOpenKeyExW failed: {e}"))?;

            let res = if enabled {
                let exe =
                    std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
                let cmd = format!("\"{}\" --minimized", exe.display());
                let mut wide: Vec<u16> = cmd.encode_utf16().collect();
                wide.push(0);
                let byte_len = wide.len() * 2;
                let bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, byte_len);
                RegSetValueExW(hkey, VALUE_NAME, Some(0), REG_SZ, Some(bytes))
                    .ok()
                    .map_err(|e| format!("RegSetValueExW failed: {e}"))
            } else {
                let status = RegDeleteValueW(hkey, VALUE_NAME);
                if status == ERROR_FILE_NOT_FOUND {
                    Ok(())
                } else {
                    status
                        .ok()
                        .map_err(|e| format!("RegDeleteValueW failed: {e}"))
                }
            };
            let _ = RegCloseKey(hkey);
            res
        }
    }
}

#[cfg(not(windows))]
mod non_win {
    use super::{HotkeyPreset, TrayAction};
    use std::sync::mpsc::Sender;
    // Tray icon & Windows startup integration

    pub struct TrayController;

    impl TrayController {
        pub fn start(
            _tx: Sender<TrayAction>,
            _ctx: egui::Context,
            _initial_locked: bool,
            _initial_hotkey: HotkeyPreset,
        ) -> Self {
            Self
        }

        pub fn set_screen_locked(&self, _locked: bool) {}
        pub fn set_hotkey(&self, _preset: HotkeyPreset) {}
    }

    pub fn signal_existing_instance() -> bool {
        false
    }

    pub fn is_autostart_enabled() -> bool {
        false
    }

    pub fn set_autostart_enabled(_enabled: bool) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(windows)]
pub use win::{
    TrayController, is_autostart_enabled, set_autostart_enabled, set_main_hwnd,
    signal_existing_instance,
};

#[cfg(not(windows))]
pub use non_win::{
    TrayController, is_autostart_enabled, set_autostart_enabled, signal_existing_instance,
};
