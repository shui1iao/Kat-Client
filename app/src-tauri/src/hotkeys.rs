//! Cross-platform global hotkey parser/validator and Win32 native RegisterHotKey runtime.
use crate::error::{Error, Result};
use crate::preferences::Hotkeys;
use std::collections::BTreeSet;

pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;
pub const MOD_WIN: u32 = 0x0008;
pub const MOD_NOREPEAT: u32 = 0x4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HotkeyAction {
    ToggleWindow,
    ModeRule,
    ModeGlobal,
    ModeDirect,
    ToggleSystemProxy,
    ToggleTun,
}

impl HotkeyAction {
    pub fn id(self) -> i32 {
        match self {
            Self::ToggleWindow => 1,
            Self::ModeRule => 2,
            Self::ModeGlobal => 3,
            Self::ModeDirect => 4,
            Self::ToggleSystemProxy => 5,
            Self::ToggleTun => 6,
        }
    }

    pub fn from_id(id: i32) -> Option<Self> {
        match id {
            1 => Some(Self::ToggleWindow),
            2 => Some(Self::ModeRule),
            3 => Some(Self::ModeGlobal),
            4 => Some(Self::ModeDirect),
            5 => Some(Self::ToggleSystemProxy),
            6 => Some(Self::ToggleTun),
            _ => None,
        }
    }

    pub fn as_key(self) -> &'static str {
        match self {
            Self::ToggleWindow => "toggle_window",
            Self::ModeRule => "mode_rule",
            Self::ModeGlobal => "mode_global",
            Self::ModeDirect => "mode_direct",
            Self::ToggleSystemProxy => "toggle_system_proxy",
            Self::ToggleTun => "toggle_tun",
        }
    }
}

fn invalid(msg: &str) -> Error {
    Error::new("SETTINGS_INVALID", msg)
}

pub fn parse_hotkey_canonical(spec: &str) -> Result<(u32, u32, String)> {
    if spec.is_empty()
        || spec.len() > 64
        || spec.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid("快捷键格式无效，请使用如 Ctrl+Shift+K 的标准组合"));
    }
    let parts: Vec<&str> = spec.split('+').collect();
    if parts.len() < 2 || parts.len() > 5 || parts.iter().any(|p| p.is_empty()) {
        return Err(invalid("快捷键必须包含至少一个修饰键和一个主键"));
    }
    let mut mods = 0u32;
    for &part in &parts[..parts.len() - 1] {
        let bit = if part.eq_ignore_ascii_case("ctrl") {
            MOD_CONTROL
        } else if part.eq_ignore_ascii_case("alt") {
            MOD_ALT
        } else if part.eq_ignore_ascii_case("shift") {
            MOD_SHIFT
        } else if part.eq_ignore_ascii_case("win") {
            MOD_WIN
        } else {
            return Err(invalid("仅支持 Ctrl、Alt、Shift、Win 修饰键"));
        };
        if mods & bit != 0 {
            return Err(invalid("快捷键中包含重复的修饰键"));
        }
        mods |= bit;
    }
    if mods == 0 {
        return Err(invalid("快捷键必须包含至少一个修饰键"));
    }

    let key_raw = parts[parts.len() - 1];
    let (vk, key_norm) = parse_key(key_raw)?;

    let mut canonical = String::new();
    for (bit, name) in [
        (MOD_CONTROL, "Ctrl"),
        (MOD_ALT, "Alt"),
        (MOD_SHIFT, "Shift"),
        (MOD_WIN, "Win"),
    ] {
        if mods & bit != 0 {
            canonical.push_str(name);
            canonical.push('+');
        }
    }
    canonical.push_str(&key_norm);
    Ok((mods, vk, canonical))
}

fn parse_key(raw: &str) -> Result<(u32, String)> {
    let bytes = raw.as_bytes();
    if bytes.len() == 1 {
        let b = bytes[0].to_ascii_uppercase();
        if b.is_ascii_uppercase() || b.is_ascii_digit() {
            return Ok((u32::from(b), (b as char).to_string()));
        }
    }
    if (bytes.len() == 2 || bytes.len() == 3) && (bytes[0] == b'F' || bytes[0] == b'f') {
        let num_str = &raw[1..];
        if !num_str.starts_with('0') {
            if let Ok(n) = num_str.parse::<u32>() {
                if (1..=12).contains(&n) {
                    return Ok((0x70 + (n - 1), format!("F{n}")));
                }
            }
        }
    }
    Err(invalid("快捷键主键仅支持 A-Z、0-9 或 F1-F12"))
}

pub fn parse_hotkey(spec: &str) -> Result<(u32, u32)> {
    let (mods, vk, _) = parse_hotkey_canonical(spec)?;
    Ok((mods, vk))
}

pub fn normalize_hotkey(spec: &str) -> Result<String> {
    if spec.is_empty() {
        return Ok(String::new());
    }
    let (_, _, canonical) = parse_hotkey_canonical(spec)?;
    Ok(canonical)
}

pub fn compile_hotkeys(h: &Hotkeys) -> Result<Vec<(HotkeyAction, u32, u32)>> {
    let items = [
        (HotkeyAction::ToggleWindow, h.toggle_window.as_str()),
        (HotkeyAction::ModeRule, h.mode_rule.as_str()),
        (HotkeyAction::ModeGlobal, h.mode_global.as_str()),
        (HotkeyAction::ModeDirect, h.mode_direct.as_str()),
        (HotkeyAction::ToggleSystemProxy, h.toggle_system_proxy.as_str()),
        (HotkeyAction::ToggleTun, h.toggle_tun.as_str()),
    ];
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (action, raw) in items {
        if raw.is_empty() {
            continue;
        }
        let (mods, vk, _) = parse_hotkey_canonical(raw)?;
        if !seen.insert((mods, vk)) {
            return Err(invalid("存在重复绑定的全局快捷键"));
        }
        out.push((action, mods, vk));
    }
    Ok(out)
}

#[cfg(all(windows, feature = "desktop"))]
mod runtime {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;
    use windows_sys::Win32::{
        Foundation::GetLastError,
        System::Threading::GetCurrentThreadId,
        UI::{
            Input::KeyboardAndMouse::{RegisterHotKey, UnregisterHotKey},
            WindowsAndMessaging::{
                GetMessageW, PeekMessageW, PostThreadMessageW, MSG, PM_NOREMOVE, WM_APP, WM_HOTKEY,
                WM_QUIT,
            },
        },
    };

    const WM_RECONFIGURE: u32 = WM_APP + 1;
    const ERROR_HOTKEY_ALREADY_REGISTERED: u32 = 1409;

    enum WorkerCmd {
        Reconfigure {
            bindings: Vec<(HotkeyAction, u32, u32)>,
            reply: mpsc::SyncSender<BTreeMap<String, String>>,
        },
        Stop,
    }

    struct WorkerHandle {
        thread_id: u32,
        cmd_tx: mpsc::Sender<WorkerCmd>,
        join: Option<JoinHandle<()>>,
    }

    struct ManagerInner {
        worker: Option<WorkerHandle>,
        errors: BTreeMap<String, String>,
        callback: Arc<dyn Fn(HotkeyAction) + Send + Sync>,
    }

    pub struct HotkeyManager {
        inner: Mutex<ManagerInner>,
    }

    fn apply_bindings(
        registered: &mut Vec<i32>,
        bindings: &[(HotkeyAction, u32, u32)],
    ) -> BTreeMap<String, String> {
        unsafe {
            for id in registered.drain(..) {
                let _ = UnregisterHotKey(std::ptr::null_mut(), id);
            }
        }
        let mut errors = BTreeMap::new();
        for &(action, mods, vk) in bindings {
            let id = action.id();
            let ok = unsafe { RegisterHotKey(std::ptr::null_mut(), id, mods | MOD_NOREPEAT, vk) };
            if ok != 0 {
                registered.push(id);
            } else {
                let code = unsafe { GetLastError() };
                let msg = if code == ERROR_HOTKEY_ALREADY_REGISTERED {
                    "快捷键已被其他应用占用"
                } else {
                    "无法注册系统全局快捷键"
                };
                errors.insert(action.as_key().into(), msg.into());
            }
        }
        errors
    }

    fn spawn_worker(
        bindings: Vec<(HotkeyAction, u32, u32)>,
        callback: Arc<dyn Fn(HotkeyAction) + Send + Sync>,
    ) -> Option<(WorkerHandle, BTreeMap<String, String>)> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<(u32, BTreeMap<String, String>)>(1);
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let join = std::thread::Builder::new()
            .name("kat-hotkeys".into())
            .spawn(move || unsafe {
                let mut msg: MSG = std::mem::zeroed();
                let _ = PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
                let tid = GetCurrentThreadId();
                let mut registered = Vec::new();
                let initial_errors = apply_bindings(&mut registered, &bindings);
                let _ = ready_tx.send((tid, initial_errors));

                loop {
                    let ret = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                    if ret <= 0 {
                        break;
                    }
                    if msg.message == WM_HOTKEY {
                        if let Some(action) = HotkeyAction::from_id(msg.wParam as i32) {
                            callback(action);
                        }
                    } else if msg.message == WM_RECONFIGURE {
                        let mut should_stop = false;
                        while let Ok(cmd) = cmd_rx.try_recv() {
                            match cmd {
                                WorkerCmd::Reconfigure { bindings, reply } => {
                                    let errs = apply_bindings(&mut registered, &bindings);
                                    let _ = reply.send(errs);
                                }
                                WorkerCmd::Stop => {
                                    should_stop = true;
                                }
                            }
                        }
                        if should_stop {
                            break;
                        }
                    }
                }

                for id in registered.drain(..) {
                    let _ = UnregisterHotKey(std::ptr::null_mut(), id);
                }
            })
            .ok()?;

        match ready_rx.recv_timeout(Duration::from_secs(3)) {
            Ok((thread_id, errors)) => Some((
                WorkerHandle {
                    thread_id,
                    cmd_tx,
                    join: Some(join),
                },
                errors,
            )),
            Err(_) => {
                drop(join);
                None
            }
        }
    }

    fn stop_worker(mut worker: WorkerHandle) {
        let _ = worker.cmd_tx.send(WorkerCmd::Stop);
        unsafe {
            let _ = PostThreadMessageW(worker.thread_id, WM_QUIT, 0, 0);
        }
        if let Some(join) = worker.join.take() {
            let _ = join.join();
        }
    }

    impl HotkeyManager {
        pub fn new(callback: impl Fn(HotkeyAction) + Send + Sync + 'static) -> Self {
            Self {
                inner: Mutex::new(ManagerInner {
                    worker: None,
                    errors: BTreeMap::new(),
                    callback: Arc::new(callback),
                }),
            }
        }

        pub fn apply(&self, hotkeys: &Hotkeys) -> BTreeMap<String, String> {
            let bindings = match compile_hotkeys(hotkeys) {
                Ok(b) => b,
                Err(_) => return self.errors(),
            };
            let mut inner = self.inner.lock().unwrap();
            if bindings.is_empty() {
                if let Some(worker) = inner.worker.take() {
                    stop_worker(worker);
                }
                inner.errors.clear();
                return BTreeMap::new();
            }

            if let Some(worker) = inner.worker.as_ref() {
                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                let sent = worker
                    .cmd_tx
                    .send(WorkerCmd::Reconfigure {
                        bindings: bindings.clone(),
                        reply: reply_tx,
                    })
                    .is_ok();
                let posted = sent
                    && unsafe { PostThreadMessageW(worker.thread_id, WM_RECONFIGURE, 0, 0) } != 0;
                if posted {
                    if let Ok(errors) = reply_rx.recv_timeout(Duration::from_secs(3)) {
                        inner.errors = errors.clone();
                        return errors;
                    }
                }
                if let Some(old) = inner.worker.take() {
                    stop_worker(old);
                }
            }

            let cb = inner.callback.clone();
            if let Some((worker, errors)) = spawn_worker(bindings, cb) {
                inner.worker = Some(worker);
                inner.errors = errors.clone();
                errors
            } else {
                let mut errs = BTreeMap::new();
                for (action, _, _) in compile_hotkeys(hotkeys).unwrap_or_default() {
                    errs.insert(action.as_key().into(), "无法启动全局快捷键监听线程".into());
                }
                inner.errors = errs.clone();
                errs
            }
        }

        pub fn errors(&self) -> BTreeMap<String, String> {
            self.inner.lock().unwrap().errors.clone()
        }

        pub fn shutdown(&self) {
            let mut inner = self.inner.lock().unwrap();
            if let Some(worker) = inner.worker.take() {
                stop_worker(worker);
            }
            inner.errors.clear();
        }
    }

    impl Drop for HotkeyManager {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

#[cfg(all(windows, feature = "desktop"))]
pub use runtime::HotkeyManager;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_valid_hotkeys() {
        assert_eq!(parse_hotkey("Ctrl+Shift+K").unwrap(), (MOD_CONTROL | MOD_SHIFT, b'K' as u32));
        assert_eq!(
            parse_hotkey_canonical("shift+ctrl+k").unwrap(),
            (MOD_CONTROL | MOD_SHIFT, b'K' as u32, "Ctrl+Shift+K".into())
        );
        assert_eq!(
            parse_hotkey_canonical("Win+Alt+9").unwrap(),
            (MOD_ALT | MOD_WIN, b'9' as u32, "Alt+Win+9".into())
        );
        assert_eq!(
            parse_hotkey_canonical("alt+f1").unwrap(),
            (MOD_ALT, 0x70, "Alt+F1".into())
        );
        assert_eq!(
            parse_hotkey_canonical("Ctrl+Alt+Shift+Win+F12").unwrap(),
            (
                MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_WIN,
                0x7B,
                "Ctrl+Alt+Shift+Win+F12".into()
            )
        );
        assert_eq!(normalize_hotkey("").unwrap(), "");
        assert_eq!(normalize_hotkey("win+ctrl+f5").unwrap(), "Ctrl+Win+F5");
    }

    #[test]
    fn rejects_malformed_or_unsupported_hotkeys() {
        for bad in [
            "",
            "K",
            "F1",
            "Ctrl",
            "Ctrl+",
            "+K",
            "Ctrl++K",
            "Ctrl + K",
            "Ctrl+Ctrl+K",
            "Meta+K",
            "Control+K",
            "Ctrl+F0",
            "Ctrl+F13",
            "Ctrl+F01",
            "Ctrl+Space",
            "Ctrl+Enter",
            "Ctrl+K\n",
            "K+Ctrl",
            "Ctrl+Alt",
        ] {
            assert!(parse_hotkey(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn compile_hotkeys_rejects_duplicates_across_actions_even_reordered() {
        let mut h = Hotkeys::default();
        assert!(compile_hotkeys(&h).unwrap().is_empty());

        h.toggle_window = "Ctrl+Alt+K".into();
        h.mode_rule = "Alt+Ctrl+k".into();
        assert!(compile_hotkeys(&h).is_err());

        h.mode_rule = "Ctrl+Alt+1".into();
        h.mode_global = "Ctrl+Alt+2".into();
        h.mode_direct = "Ctrl+Alt+3".into();
        h.toggle_system_proxy = "Ctrl+Shift+P".into();
        h.toggle_tun = "Ctrl+Shift+T".into();
        let compiled = compile_hotkeys(&h).unwrap();
        assert_eq!(compiled.len(), 6);
        assert_eq!(compiled[0], (HotkeyAction::ToggleWindow, MOD_CONTROL | MOD_ALT, b'K' as u32));
        assert_eq!(compiled[5], (HotkeyAction::ToggleTun, MOD_CONTROL | MOD_SHIFT, b'T' as u32));
    }
}
