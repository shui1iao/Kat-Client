//! Main-window Desktop Acrylic. The documented, verifiable DWM path is used;
//! older Windows (including the unverified Win10 accent-policy path) stay solid.
//! Tauri 2.12.5 discards window-vibrancy's native result, so set_effects() alone
//! must never be treated as evidence that Acrylic was enabled.

#[cfg(all(windows,feature="desktop"))]
pub(crate) const MAIN_WINDOW_HIDDEN_EVENT: &str = "main-window-hidden";

fn allowed(transparency: Option<u32>, high_contrast: Option<bool>, composition: Option<bool>, supported: bool) -> bool {
    transparency == Some(1) && high_contrast == Some(false) && composition == Some(true) && supported
}

/// Conservative main-window hidden projection: `!(visible && !minimized)`.
/// If reading `is_visible` or `is_minimized` fails (`None`), conservatively treat
/// the window as visible (`false`) so rendering and backdrop refresh remain active.
/// Focus state is never consulted.
pub(crate) fn main_window_hidden(visible: Option<bool>, minimized: Option<bool>) -> bool {
    match (visible, minimized) {
        (Some(visible), Some(minimized)) => !visible || minimized,
        _ => false,
    }
}

pub(crate) fn take_hidden_change(last_hidden: &mut Option<bool>, hidden: bool) -> Option<bool> {
    if *last_hidden == Some(hidden) {
        None
    } else {
        *last_hidden = Some(hidden);
        Some(hidden)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Snapshot { enabled: bool, focused: bool, theme: &'static str, reason: &'static str }

#[derive(Default)]
struct State { dark: bool, ready: bool, hidden: bool, pending_force: bool, #[cfg(all(windows,feature="desktop"))] applied_dark: Option<bool>, last: Option<Snapshot> }

impl State {
    fn request_theme(&mut self, dark: bool) {
        self.dark = dark;
        self.ready = true;
        self.pending_force = true;
    }

    fn begin_refresh(&mut self, hidden: bool, force: bool) -> Option<bool> {
        if hidden {
            self.hidden = true;
            self.pending_force |= force;
            None
        } else {
            let resumed = std::mem::take(&mut self.hidden);
            let pending = std::mem::take(&mut self.pending_force);
            Some(force || resumed || pending)
        }
    }

    fn should_emit(&mut self, force: bool, snapshot: Snapshot) -> bool {
        if force || self.last != Some(snapshot) {
            self.last = Some(snapshot);
            true
        } else {
            false
        }
    }
}

#[cfg(all(windows, feature = "desktop"))]
mod native {
    use super::{allowed, main_window_hidden, Snapshot, State};
    use std::{ffi::c_void, mem::size_of, sync::Mutex, time::Duration};
    use tauri::{Emitter, Manager, WebviewWindow, window::{Color, Effect}, utils::config::WindowEffectsConfig};
    use windows_sys::Win32::{Foundation::HWND, System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD}, UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETHIGHCONTRAST}};

    // SDK dwmapi.h ABI; these system DLL entry points exist since Vista. Using
    // the existing Win32 dependency without adding features or a new runtime.
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmIsCompositionEnabled(enabled: *mut i32) -> i32;
        fn DwmSetWindowAttribute(hwnd: HWND, attribute: u32, value: *const c_void, size: u32) -> i32;
        fn DwmGetWindowAttribute(hwnd: HWND, attribute: u32, value: *mut c_void, size: u32) -> i32;
        fn DwmExtendFrameIntoClientArea(hwnd: HWND, margins: *const Margins) -> i32;
        fn DwmEnableBlurBehindWindow(hwnd: HWND, blur_behind: *const DwmBlurBehind) -> i32;
    }
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
    // Microsoft: DWMSBT_TRANSIENTWINDOW = Desktop/Background Acrylic on Win11.
    const DWMSBT_TRANSIENTWINDOW: i32 = 3;
    const DWMSBT_NONE: i32 = 1;
    const DWM_BB_ENABLE: u32 = 1;

    #[repr(C)]
    struct Margins { cx_left_width: i32, cx_right_width: i32, cy_top_height: i32, cy_bottom_height: i32 }
    // dwmapi.h wraps DWM_BLURBEHIND in pshpack1.h (20 bytes on x64).
    #[repr(C, packed(1))]
    struct DwmBlurBehind { dw_flags: u32, f_enable: i32, h_rgn_blur: *mut c_void, f_transition_on_maximized: i32 }

    #[repr(C)]
    struct HighContrast { size: u32, flags: u32, scheme: *mut u16 }

    #[derive(Default)]
    struct Controller(Mutex<State>);

    fn transparency() -> Option<u32> {
        let key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0".encode_utf16().collect();
        let name: Vec<u16> = "EnableTransparency\0".encode_utf16().collect();
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // Read only, normal-user hive. Missing/denied/unknown is deliberately solid.
        let status = unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut value as *mut u32).cast(), &mut size) };
        (status == 0 && size == size_of::<u32>() as u32).then_some(value)
    }
    fn high_contrast() -> Option<bool> {
        let mut value = HighContrast { size: size_of::<HighContrast>() as u32, flags: 0, scheme: std::ptr::null_mut() };
        let ok = unsafe { SystemParametersInfoW(SPI_GETHIGHCONTRAST, value.size, (&mut value as *mut HighContrast).cast(), 0) };
        (ok != 0).then_some(value.flags & 1 != 0) // HCF_HIGHCONTRASTON
    }
    fn composition() -> Option<bool> {
        let mut value = 0;
        (unsafe { DwmIsCompositionEnabled(&mut value) } >= 0).then_some(value != 0)
    }
    fn backdrop(hwnd: HWND) -> Option<i32> {
        let mut value = 0i32;
        (unsafe { DwmGetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, (&mut value as *mut i32).cast(), size_of::<i32>() as u32) } >= 0).then_some(value)
    }
    fn set_attribute(hwnd: HWND, attribute: u32, value: i32) -> bool {
        unsafe { DwmSetWindowAttribute(hwnd, attribute, (&value as *const i32).cast(), size_of::<i32>() as u32) >= 0 }
    }
    // tao enables DwmEnableBlurBehindWindow with an empty region when transparent(true)
    // is set, which forces clear unblurred transparency and suppresses Win11 Acrylic.
    fn disable_legacy_blur_behind(hwnd: HWND) -> bool {
        let bb = DwmBlurBehind { dw_flags: DWM_BB_ENABLE, f_enable: 0, h_rgn_blur: std::ptr::null_mut(), f_transition_on_maximized: 0 };
        unsafe { DwmEnableBlurBehindWindow(hwnd, &bb) >= 0 }
    }
    // Win11 system backdrop requires extending the DWM glass frame into the client area.
    fn extend_frame(hwnd: HWND, all: bool) -> bool {
        let v = if all { -1 } else { 0 };
        let m = Margins { cx_left_width: v, cx_right_width: v, cy_top_height: v, cy_bottom_height: v };
        unsafe { DwmExtendFrameIntoClientArea(hwnd, &m) >= 0 }
    }
    fn opaque(dark: bool) -> Color { if dark { Color(12,15,24,255) } else { Color(236,239,246,255) } }

    fn refresh(window: &WebviewWindow, force: bool) {
        let hidden = main_window_hidden(window.is_visible().ok(), window.is_minimized().ok());
        refresh_with_hidden(window, hidden, force);
    }

    fn refresh_with_hidden(window: &WebviewWindow, hidden: bool, force: bool) -> Option<Snapshot> {
        let controller = window.state::<Controller>();
        let mut state = controller.0.lock().unwrap();
        let force = state.begin_refresh(hidden, force)?;
        let theme = if state.dark { "dark" } else { "light" };
        let hwnd = window.hwnd().ok().map(|h| h.0);
        let current = hwnd.and_then(backdrop);
        let mut reason = "pending-theme";
        let mut enabled = false;
        let mut attempted = false;
        if state.ready {
            reason = if current.is_none() { "unsupported" } else { "system-opaque" };
            if allowed(transparency(), high_contrast(), composition(), current.is_some()) {
                if state.applied_dark == Some(state.dark) && current == Some(DWMSBT_TRANSIENTWINDOW) {
                    enabled = true;
                } else if let Some(hwnd) = hwnd {
                    attempted = true;
                    // Clear tao's empty-region blur-behind, extend the DWM sheet-of-glass
                    // frame across the client area, then apply and verify Win11 Desktop Acrylic.
                    enabled = disable_legacy_blur_behind(hwnd)
                        && extend_frame(hwnd, true)
                        && window.set_effects(WindowEffectsConfig { effects: vec![Effect::Acrylic], ..Default::default() }).is_ok()
                        && set_attribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, i32::from(state.dark))
                        && set_attribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_TRANSIENTWINDOW)
                        && backdrop(hwnd) == Some(DWMSBT_TRANSIENTWINDOW)
                        && window.set_background_color(Some(Color(0,0,0,0))).is_ok();
                }
                reason = if enabled { "enabled" } else { "native-failed" };
            }
        }
        if enabled {
            state.applied_dark = Some(state.dark);
        } else {
            // An opaque WebView is also the native safety net: no transparent
            // holes even while the DOM receives the disabled event.
            if force || attempted || state.last.is_none_or(|s| s.enabled || s.theme != theme) {
                let _ = window.set_background_color(Some(opaque(state.dark)));
            }
            if attempted || state.applied_dark.is_some() {
                let _ = window.set_effects(None::<WindowEffectsConfig>);
                if let Some(hwnd) = hwnd {
                    let _ = set_attribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_NONE);
                    let _ = extend_frame(hwnd, false);
                    let _ = disable_legacy_blur_behind(hwnd);
                }
            }
            state.applied_dark = None;
        }
        let snapshot = Snapshot { enabled, focused: window.is_focused().unwrap_or(false), theme, reason };
        if state.should_emit(force, snapshot) {
            // Only fixed, typed state goes to the existing local main WebView;
            // no eval, user scripts, paths, window labels, or additional IPC ACL.
            let _ = window.emit_to("main", "native-backdrop", snapshot);
        }
        Some(snapshot)
    }

    pub fn request(window: &WebviewWindow, dark: bool) -> tauri::Result<()> {
        let w = window.clone();
        window.run_on_main_thread(move || {
            { let Some(c) = w.try_state::<Controller>() else { return; }; let mut s = c.0.lock().unwrap(); s.request_theme(dark); }
            refresh(&w, true);
        })
    }
    pub fn prepare_first(window: &WebviewWindow, dark: bool) -> Option<Snapshot> {
        window.try_state::<Controller>()?.0.lock().unwrap().request_theme(dark);
        refresh_with_hidden(window, false, true)
    }
    pub fn solid_first(window: &WebviewWindow, dark: bool) -> tauri::Result<()> {
        {
            let controller = window.state::<Controller>();
            let mut state = controller.0.lock().unwrap();
            state.request_theme(dark);
            // The WebView is now opaque. Do not reuse a previous transparent result.
            state.applied_dark = None;
        }
        window.set_background_color(Some(opaque(dark)))
    }
    pub fn sync_visibility(window: &WebviewWindow, hidden: bool) {
        if hidden {
            if let Some(c) = window.try_state::<Controller>() { c.0.lock().unwrap().hidden = true; }
            return;
        }
        let w = window.clone();
        let _ = window.run_on_main_thread(move || refresh(&w, true));
    }
    pub fn install(window: &WebviewWindow) {
        let app = window.app_handle();
        let initial_hidden = main_window_hidden(window.is_visible().ok(), window.is_minimized().ok());
        app.manage(Controller(Mutex::new(State { hidden: initial_hidden, ..Default::default() })));
        // Clear tao's empty-region blur-behind immediately so the window never
        // renders as unblurred transparent glass before Acrylic is verified.
        if let Ok(hwnd) = window.hwnd() { let _ = disable_legacy_blur_behind(hwnd.0); }
        // Stay opaque until the page has registered its listener and supplied
        // its *actual* theme (kat.theme itself remains frontend-owned).
        let _ = window.set_background_color(Some(opaque(true)));
        window.on_window_event({ let a = app.clone(); move |event| {
            if matches!(event, tauri::WindowEvent::Focused(_) | tauri::WindowEvent::ThemeChanged(_) | tauri::WindowEvent::Resized(_)) {
                if let Some(w) = a.get_webview_window("main") { refresh(&w, false); }
            }
        }});
        // Tauri doesn't expose WM_SETTINGCHANGE/high-contrast notifications.
        // Read-only native refresh handles transparency/contrast toggled while
        // focused too (<=1s); it never changes OS settings or the window's theme.
        let a = app.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if a.get_webview_window("main").is_none() { break; }
                let a2 = a.clone();
                if a.run_on_main_thread(move || { if let Some(w) = a2.get_webview_window("main") { refresh(&w, false); } }).is_err() { break; }
            }
        });
    }
}
#[cfg(all(windows, feature = "desktop"))]
pub use native::{install, prepare_first, solid_first, request, sync_visibility};

#[cfg(test)]
mod tests {
    use super::{allowed, main_window_hidden, take_hidden_change, Snapshot, State};
    #[test]
    fn acrylic_needs_every_positive_system_gate() {
        assert!(allowed(Some(1), Some(false), Some(true), true));
        for transparency in [None, Some(0), Some(2)] { assert!(!allowed(transparency, Some(false), Some(true), true)); }
        for contrast in [None, Some(true)] { assert!(!allowed(Some(1), contrast, Some(true), true)); }
        for composition in [None, Some(false)] { assert!(!allowed(Some(1), Some(false), composition, true)); }
        assert!(!allowed(Some(1), Some(false), Some(true), false));
    }

    #[test]
    fn visibility_projection_is_conservative_on_errors_and_never_uses_focus() {
        assert!(!main_window_hidden(Some(true), Some(false)));
        assert!(main_window_hidden(Some(false), Some(false)));
        assert!(main_window_hidden(Some(true), Some(true)));
        assert!(main_window_hidden(Some(false), Some(true)));
        for (vis, min) in [(None, Some(false)), (None, Some(true)), (Some(false), None), (Some(true), None), (None, None)] {
            assert!(!main_window_hidden(vis, min), "read failure ({vis:?}, {min:?}) must stay conservative/drawable");
        }
        let mut last = None;
        assert_eq!(take_hidden_change(&mut last, false), Some(false));
        assert_eq!(take_hidden_change(&mut last, false), None);
        assert_eq!(take_hidden_change(&mut last, true), Some(true));
        assert_eq!(take_hidden_change(&mut last, true), None);
        assert_eq!(take_hidden_change(&mut last, false), Some(false));
    }

    #[test]
    fn acrylic_hidden_skips_refresh_preserves_requested_theme_and_forces_show_emit() {
        let mut state = State::default();
        state.request_theme(true);
        assert!(state.ready && state.dark);
        let snap_dark = Snapshot { enabled: true, focused: true, theme: "dark", reason: "enabled" };
        let force = state.begin_refresh(false, false).expect("visible should refresh");
        assert!(force, "initial theme request must force refresh");
        assert!(state.should_emit(force, snap_dark));
        assert!(!state.should_emit(false, snap_dark));

        // Hidden/minimized skips refresh completely.
        assert_eq!(state.begin_refresh(true, false), None);
        assert!(state.hidden);

        // Theme request while hidden is retained and forces the next visible refresh.
        state.request_theme(false);
        assert!(state.ready && !state.dark);
        assert_eq!(state.begin_refresh(true, true), None);

        // Restoring visibility forces refresh even when entered via a non-force tick/event,
        // and does not drop native-backdrop even if the snapshot matches `last`.
        state.request_theme(true);
        assert_eq!(state.begin_refresh(true, true), None);
        let resume_force = state.begin_refresh(false, false).expect("restored window must refresh");
        assert!(resume_force, "restoring from hidden must force re-verification");
        assert!(state.should_emit(resume_force, snap_dark), "forced resume must emit native-backdrop");
        assert_eq!(state.begin_refresh(false, false), Some(false));
    }
}
