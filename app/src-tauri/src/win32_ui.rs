//! The host owns one invisible top-level window (not HWND_MESSAGE: we also
//! need Explorer's TaskbarCreated broadcast). WinUI owns the main window.
use super::{show_main, App, AppContext, Error, Result};
use crate::{preferences, safe_log::HostEvent, tray_native, tray_popup::PopupPoint};
use std::{
    cell::RefCell,
    collections::VecDeque,
    mem::size_of,
    ptr::{null, null_mut},
    sync::{Arc, Mutex, Weak},
};
use windows_sys::{core::w, Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    System::{Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
             LibraryLoader::GetModuleHandleW},
    UI::{Shell::{Shell_NotifyIconGetRect, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP,
                 NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, NOTIFYICONIDENTIFIER},
         WindowsAndMessaging::*},
}};

const TRAY_ID: u32 = 1;
const TRAY_CLICK: u32 = WM_APP + 1;
const DISPATCH: u32 = WM_APP + 2;
const FINISHED: u32 = WM_APP + 3;
type Work = Box<dyn FnOnce() + Send>;
thread_local! {
    static CURRENT: RefCell<Weak<AppContext>> = RefCell::new(Weak::new());
}

pub(super) struct Ui {
    window: usize,
    explorer_ready: u32,
    queue: Mutex<VecDeque<Work>>,
}

// Only the UI thread touches COM and the window lifetime. Other threads post
// wakeups, never pointers. A forged WM_APP cannot supply arbitrary work.
pub(super) struct Window(HWND);
impl Window {
    pub(super) fn create() -> Result<(Self, Ui)> {
        let failed = || Error::new("WINDOW_FAILED", "无法初始化系统通知窗口");
        unsafe {
            if CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) < 0 {
                return Err(failed());
            }
            let mut window = Self(null_mut());
            let class = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: GetModuleHandleW(null()),
                lpszClassName: w!("Kat.NotificationHost"),
                ..Default::default()
            };
            let explorer_ready = RegisterWindowMessageW(w!("TaskbarCreated"));
            if explorer_ready == 0 || RegisterClassW(&class) == 0 {
                return Err(failed());
            }
            window.0 = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                // Not "Kat": wake_existing's legacy fallback must not restore
                // this invisible notification HWND instead of the WinUI child.
                class.lpszClassName, w!("Kat.NotificationHost"), WS_POPUP, 0, 0, 0, 0,
                null_mut(), null_mut(), class.hInstance, null());
            if window.0.is_null() { return Err(failed()); }
            let ui = Ui { window: window.0 as usize, explorer_ready, queue: Mutex::default() };
            Ok((window, ui))
        }
    }

    pub(super) fn pump(&self, app: &App) {
        CURRENT.with(|slot| slot.replace(Arc::downgrade(app)));
        restore_icon(app);
        tray_native::prewarm(app);
        if cfg!(feature = "winui-embedded") { super::software_updates::start(app.clone()); }
        unsafe {
            let mut msg = MSG::default();
            while !app.host.native.finished() {
                if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                    // WM_QUIT is not authorization to skip cleanup or confirmation.
                    if !app.host.native.finished() { request_close(app); }
                    continue;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            CURRENT.with(|slot| slot.replace(Weak::new()));
            tray_native::destroy();
            Shell_NotifyIconW(NIM_DELETE, &icon_id(self.0));
        }
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() { DestroyWindow(self.0); }
            CoUninitialize();
        }
    }
}

impl AppContext {
    pub(super) fn clipboard_owner(&self) -> HWND { self.ui.window as HWND }

    pub(crate) fn post_ui(&self, work: impl FnOnce() + Send + 'static) -> Result<()> {
        let mut queue = self.ui.queue.lock().unwrap();
        if self.host.native.finished()
            || unsafe { PostMessageW(self.ui.window as HWND, DISPATCH, 0, 0) } == 0
        {
            return Err(Error::new("WINDOW_FAILED", "无法安排窗口操作"));
        }
        // The receiver takes this mutex before consuming the wakeup.
        queue.push_back(Box::new(work));
        Ok(())
    }

    pub(super) fn finish(&self) {
        self.host.native.finish();
        // If the queue was full the pump will observe finished on its next turn.
        unsafe { PostMessageW(self.ui.window as HWND, FINISHED, 0, 0); }
    }
}

fn request_close(app: &App) {
    if app.host.native.disconnected() {
        super::quit(app.clone());
    } else if app.host.native.ready() {
        super::tray_select_native(app, String::new(), "quit".into());
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let Some(app) = CURRENT.with(|slot| slot.borrow().upgrade()) else {
        return DefWindowProcW(hwnd, msg, wp, lp);
    };
    if msg == FINISHED && app.host.native.finished() {
        // Wake nested system dialog loops as well as the outer message pump.
        PostQuitMessage(0);
        return 0;
    }
    match msg {
        WM_CLOSE => request_close(&app),
        DISPATCH => {
            let work = app.ui.queue.lock().unwrap().pop_front();
            if let Some(work) = work { work(); }
        }
        TRAY_CLICK if wp == TRAY_ID as usize => match lp as u32 {
            WM_RBUTTONUP => tray_native::show(&app, popup_anchor(hwnd)),
            WM_LBUTTONUP => {
                let mode = app.host.settings.lock().unwrap().tray_click;
                let (visible, minimized) = app.host.native.visibility();
                match preferences::tray_action(mode, true, visible, minimized) {
                    preferences::TrayAction::Show => show_main(&app),
                    preferences::TrayAction::Hide => super::hide_main_to_tray(&app),
                    preferences::TrayAction::Ignore => {}
                }
            }
            _ => {}
        },
        m if m == app.ui.explorer_ready => restore_icon(&app),
        _ => return DefWindowProcW(hwnd, msg, wp, lp),
    }
    0
}

fn popup_anchor(hwnd: HWND) -> PopupPoint {
    let mut p = POINT::default();
    if unsafe { GetCursorPos(&mut p) } != 0 && (p.x != 0 || p.y != 0) {
        return PopupPoint { x: p.x.into(), y: p.y.into() };
    }
    let id = NOTIFYICONIDENTIFIER {
        cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
        hWnd: hwnd, uID: TRAY_ID, ..Default::default()
    };
    let mut r = RECT::default();
    if unsafe { Shell_NotifyIconGetRect(&id, &mut r) } >= 0 {
        return PopupPoint { x: (r.left as f64 + r.right as f64) * 0.5,
                            y: (r.top as f64 + r.bottom as f64) * 0.5 };
    }
    PopupPoint { x: 0.0, y: 0.0 }
}

fn icon_id(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd, uID: TRAY_ID, ..Default::default()
    }
}

fn restore_icon(app: &App) {
    if !ensure_tray(app) { show_main(app); }
}

pub(super) fn ensure_tray(app: &App) -> bool {
    let mut data = icon_id(app.ui.window as HWND);
    data.uCallbackMessage = TRAY_CLICK;
    data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    data.szTip[..3].copy_from_slice(&[b'K' as u16, b'a' as u16, b't' as u16]);
    // Use the default (pre-v4) callback contract: WPARAM=id, LPARAM=mouse message.
    let result = unsafe {
        // A shared resource belongs to the module and must not be DestroyIcon'd.
        data.hIcon = LoadImageW(GetModuleHandleW(null()), 1usize as _, IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED);
        if data.hIcon.is_null() {
            Err(Error::new("TRAY_ICON_FAILED", "系统托盘图标不可用"))
        } else if Shell_NotifyIconW(NIM_MODIFY, &data) != 0 {
            Ok(())
        } else {
            let built = (Shell_NotifyIconW(NIM_ADD, &data) != 0).then_some(())
                .ok_or_else(|| Error::new("TRAY_CREATE_FAILED", "无法创建系统通知区域图标"));
            crate::tray_lifecycle::verified(built, |_| {
                if Shell_NotifyIconW(NIM_MODIFY, &data) == 0 {
                    Shell_NotifyIconW(NIM_DELETE, &data);
                    Err(Error::new("TRAY_ICON_FAILED", "无法刷新系统通知区域图标"))
                } else { Ok(()) }
            })
        }
    };
    app.host.record(HostEvent::Tray, &result);
    result.is_ok()
}
