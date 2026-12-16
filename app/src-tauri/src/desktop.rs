#[path = "desktop_update.rs"]
mod software_updates;

use crate::{
    core_process::CoreProcess as Supervisor,
    error::{Error, Result},
    lifecycle::{FlagReset, LifecycleFlags, QuitAdmission},
    protocol::validate_public,
    supervisor::Life,
    windows::network::{NetworkController, NetworkStatus},
};
use serde_json::Value;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

#[path = "win32_ui.rs"]
mod win32_ui;
use win32_ui::ensure_tray;

pub(crate) type App = Arc<AppContext>;

pub(crate) struct AppContext {
    host: Host,
    updates: software_updates::State,
    ui: win32_ui::Ui,
}

impl AppContext {
    pub(crate) fn host(&self) -> &Host { &self.host }
    fn updates(&self) -> &software_updates::State { &self.updates }
}

#[path = "native_ui.rs"]
mod native_ui;
use native_ui::NativeEvents;

pub(super) struct Host {
    pub(super) tray_state: std::sync::Mutex<crate::tray_controls::MenuState>,
    core: Option<Supervisor>,
    core_error: Error,
    network: Arc<NetworkController>,
    pub(super) lifecycle: LifecycleFlags,
    pub(super) update_listener_stop: Arc<AtomicBool>,
    events: Arc<std::sync::Mutex<crate::safe_log::Ring>>,
    settings: std::sync::Mutex<crate::preferences::DesktopPreferences>,
    settings_lock: std::sync::Mutex<()>,
    native: native_ui::Bridge,
    control: tokio::sync::Mutex<()>,
    // Startup elevation intentionally releases control during authorization.
    // Serialize only TUN intent writers across that gap, never quit or proxy.
    tun_intent: tokio::sync::Mutex<()>,
    starting: AtomicBool,
    store: crate::user_store::Store,
    hotkeys: crate::hotkeys::HotkeyManager,
    _instance: crate::windows::identity::Handle,
}

impl Host {
    fn record<T>(&self, event: crate::safe_log::HostEvent, result: &Result<T>) {
        self.events
            .lock()
            .unwrap()
            .record(event, result.as_ref().err().map(|e| e.code.as_str()));
    }
    pub(super) fn tray_native_busy(&self) -> bool {
        self.starting.load(Ordering::SeqCst) || self.native.disconnected() || self.lifecycle.tray_native_busy()
    }
    fn ensure_not_app_restarting(&self) -> Result<()> {
        if self.native.disconnected() || self.lifecycle.quitting.load(Ordering::SeqCst) {
            return Err(Error::new("CORE_BUSY", "应用正在退出"));
        }
        self.lifecycle.ensure_not_app_restarting()
    }
}

async fn core_request(
    state: &Host,
    method: String,
    params: Option<Value>,
) -> Result<Value> {
    let mut params = params.unwrap_or(Value::Null);
    validate_public(&method, &params)?;
    state.ensure_not_app_restarting()?;
    if method == "subscription.preview" {
        let m = params
            .as_object_mut()
            .ok_or_else(|| Error::new("INVALID_PARAMS", "请求参数必须是对象"))?;
        if m.keys().any(|k| k.starts_with('_')) {
            return Err(Error::new("INVALID_PARAMS", "内部保留参数不可由前端传入"));
        }
        let mode = m
            .get("download_mode")
            .and_then(Value::as_str)
            .unwrap_or("auto");
        if !["auto", "direct", "proxy"].contains(&mode) {
            return Err(Error::new("INVALID_PARAMS", "订阅下载模式无效"));
        }
        if let Ok((endpoint, expected)) = state.network.bootstrap_snapshot().await {
            m.insert("_egress".into(), expected);
            m.insert(
                "_resource_proxy".into(),
                serde_json::to_value(endpoint)
                    .map_err(|_| Error::new("INVALID_PARAMS", "代理快照序列化失败"))?,
            );
        }
    }
    if method == "icon.get" {
        let m = params
            .as_object_mut()
            .ok_or_else(|| Error::new("INVALID_PARAMS", "请求参数必须是对象"))?;
        if m.keys().any(|k| k.starts_with('_')) {
            return Err(Error::new("INVALID_PARAMS", "内部保留参数不可由前端传入"));
        }
        if let Ok((endpoint, expected)) = state.network.bootstrap_snapshot().await {
            m.insert("_egress".into(), expected);
            m.insert(
                "_system_proxy".into(),
                serde_json::to_value(endpoint)
                    .map_err(|_| Error::new("INVALID_PARAMS", "代理快照序列化失败"))?,
            );
        }
    }
    let _control = crate::lifecycle::accepted_control(&state.control, &method).await;
    state.ensure_not_app_restarting()?;
    let core = state.core.as_ref().ok_or_else(|| state.core_error.clone())?;
    if ["core.stop", "document.apply", "core.reload"].contains(&method.as_str()) {
        let id = state.events.lock().unwrap().begin(&method);
        let started = std::time::Instant::now();
        let result = state
            .network
            .core_mutation(&method, params, Duration::from_secs(15))
            .await;
        state.events.lock().unwrap().operation(
            crate::safe_log::HostEvent::Core,
            &method,
            id,
            crate::log_context::Phase::Complete,
            result.as_ref().err().map(|e| e.code.as_str()),
            started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            result.as_ref().err().map(|_| id),
        );
        return result;
    }
    let timeout = crate::protocol::request_timeout(&method);
    let quiet = matches!(
        method.as_str(),
        "logs.get"
            | "logs.connections"
            | "logs.kernel"
            | "traffic.speed_history"
            | "diagnostics.heap_top"
            | "logs.dns"
            | "dns.cache.list"
            | "status"
            | "document.get"
            | "connections.list"
            | "icon.get"
            | "icon.cached"
            | "resources.list"
    );
    let started = std::time::Instant::now();
    let operation = if !quiet {
        Some(state.events.lock().unwrap().begin(&method))
    } else {
        None
    };
    let result = core.request_public(&method, params, timeout).await;
    if let Some(id) = operation {
        state.events.lock().unwrap().operation(
            crate::safe_log::HostEvent::Core,
            &method,
            id,
            crate::log_context::Phase::Complete,
            result.as_ref().err().map(|e| e.code.as_str()),
            started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            result.as_ref().err().map(|_| id),
        );
    } else if let Err(ref e) = result {
        let id = crate::log_context::next();
        state.events.lock().unwrap().operation(
            crate::safe_log::HostEvent::Core,
            &method,
            id,
            crate::log_context::Phase::Complete,
            Some(e.code.as_str()),
            started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            Some(id),
        );
    }
    result
}

async fn update_recover(app: App) -> Result<()> {
    software_updates::recover(&app).await
}
fn update_state(app: App) -> software_updates::View {
    software_updates::view(&app)
}
fn update_check(app: App) -> Result<()> {
    software_updates::check(app)
}
fn update_download(app: App, offer: String) -> Result<()> {
    software_updates::download(app, offer)
}
fn update_install(app: App, offer: String) -> Result<()> {
    software_updates::install(&app, &offer)
}
fn update_cancel(app: App, offer: String) -> Result<()> {
    software_updates::cancel(&app, &offer)
}
async fn update_settings(app: App, auto_check: bool) -> Result<()> {
    tokio::task::spawn_blocking(move || software_updates::settings(&app, auto_check))
        .await
        .map_err(|_| Error::new("SETTINGS_IO", "更新设置保存任务被中断"))?
}
fn update_handoff_reply(app: App, nonce: String, accepted: bool) -> Result<()> {
    software_updates::answer(&app, &nonce, accepted)
}
fn update_dismiss(app: App) {
    software_updates::dismiss(&app)
}

async fn restart_kernel(app: &App, state: &Host) -> Result<()> {
    let _tun = state.tun_intent.try_lock().map_err(|_| Error::new("CORE_BUSY", "请先完成 TUN 操作"))?;
    let _reset = state.lifecycle.begin_restart_kernel()?;
    let _ = app.native_event("kernel-restarting", true);
    let result = async {
        let _control = state.control.lock().await;
        state.ensure_not_app_restarting()?;
        if state.lifecycle.quitting.load(Ordering::SeqCst)
            || state.lifecycle.installing.load(Ordering::SeqCst)
        {
            return Err(Error::new("CORE_BUSY", "应用退出或安装正在进行中"));
        }
        let intent = if cfg!(feature = "winui-embedded") {
            crate::preferences::intent(&state.store)?
        } else {
            // Preserve this process's live proxy across a kernel restart only.
            crate::preferences::NetworkIntent {
                system_proxy: state.network.status().await?.system_proxy.enabled,
                tun: false,
            }
        };
        crate::lifecycle::restart(state.network.as_ref(), intent).await
    }
    .await;
    state.record(crate::safe_log::HostEvent::Core, &result);
    let _ = app.native_event("kernel-restarting", false);
    let _ = app.native_event("network-changed", ());
    result
}

async fn core_restart(app: App, state: &Host) -> Result<()> {
    restart_kernel(&app, state).await
}

async fn network_status(
    state: &Host,
) -> Result<NetworkStatus> {
    state.network.status().await
}

async fn lan_addresses() -> Result<Vec<String>> {
    tokio::task::spawn_blocking(crate::lan::addresses)
        .await
        .map_err(|_| Error::new("ADAPTER_QUERY", "查询局域网地址任务中断"))?
}

async fn system_proxy_set(state: &Host, enabled: bool) -> Result<NetworkStatus> {
    let _control = state.control.lock().await;
    state.ensure_not_app_restarting()?;
    let id = state.events.lock().unwrap().begin("proxy.set");
    let started = std::time::Instant::now();
    let result: Result<NetworkStatus> = async {
        let status = state.network.proxy_set(enabled).await?;
        if cfg!(feature = "winui-embedded") {
            let _intent = state.settings_lock.lock().unwrap();
            crate::preferences::set_intent(&state.store, Some(enabled), None).map_err(|_| {
                Error::new(
                    "NETWORK_INTENT_PENDING",
                    "网络状态已提交，但开启意图未能保存；请重试保存，当前网络未被撤销",
                )
            })?;
        }
        Ok(status)
    }
    .await;
    state.events.lock().unwrap().operation(
        crate::safe_log::HostEvent::Proxy,
        "proxy.set",
        id,
        crate::log_context::Phase::Complete,
        result.as_ref().err().map(|e| e.code.as_str()),
        started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        result.as_ref().err().map(|_| id),
    );
    result
}

async fn tun_set(
    app: App,
    state: &Host,
    enabled: bool,
) -> Result<NetworkStatus> {
    let _tun = state.tun_intent.lock().await;
    let _control = state.control.lock().await;
    state.ensure_not_app_restarting()?;
    // Reject unsupported launch paths before entering the TUN state machine:
    // a failed handover can legitimately restore the system proxy on installed builds.
    if !cfg!(feature = "winui-embedded") {
        return Err(Error::new("INSTALL_USE_SETUP", "TUN 需要签名安装版"));
    }
    if enabled { crate::windows::security::require_installed()?; }
    let id = state.events.lock().unwrap().begin("tun.set");
    let started = std::time::Instant::now();
    let result: Result<NetworkStatus> = async {
        let off_intent = if !enabled {
            let _intent = state.settings_lock.lock().unwrap();
            crate::preferences::set_intent(&state.store, None, Some(false)).map_err(|_| {
                Error::new(
                    "NETWORK_INTENT_PENDING",
                    "TUN关闭意图未能保存；已继续尝试真实清理，请重试保存",
                )
            })
        } else {
            Ok(())
        };
        let status = state.network.tun_set(enabled).await?;
        off_intent?;
        if enabled {
            let _intent = state.settings_lock.lock().unwrap();
            crate::preferences::set_intent(&state.store, None, Some(true)).map_err(|_| {
                Error::new(
                    "NETWORK_INTENT_PENDING",
                    "网络状态已提交，但开启意图未能保存；请重试保存，当前网络未被撤销",
                )
            })?;
        }
        Ok(status)
    }
    .await;
    if result.is_ok() || !enabled {
        software_updates::set_startup_tun_pending(&app, false);
    }
    state.events.lock().unwrap().operation(
        crate::safe_log::HostEvent::Tun,
        "tun.set",
        id,
        crate::log_context::Phase::Complete,
        result.as_ref().err().map(|e| e.code.as_str()),
        started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        result.as_ref().err().map(|_| id),
    );
    result
}

async fn network_service_install(_state: &Host) -> Result<NetworkStatus> {
    Err(Error::new(
        "INSTALL_USE_SETUP",
        "请使用 Kat Setup 安装或更新；新版支持安全交接，旧版首次升级需正常退出",
    ))
}

async fn network_service_uninstall(state: &Host) -> Result<NetworkStatus> {
    let _tun = state.tun_intent.try_lock().map_err(|_| Error::new("CORE_BUSY", "请先完成 TUN 操作"))?;
    let _control = state.control.lock().await;
    state.ensure_not_app_restarting()?;
    if state
        .lifecycle
        .installing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(Error::new("INSTALL_BUSY", "服务安装或卸载操作正在进行中"));
    }
    let _guard = FlagReset(&state.lifecycle.installing);
    crate::windows::security::require_installed()?;
    let r = state.network.install(true).await;
    state.record(crate::safe_log::HostEvent::Service, &r);
    r
}

async fn desktop_settings_get(app: App) -> Result<crate::preferences::SettingsReply> {
    tokio::task::spawn_blocking(move || {
        let state = app.host();
        let _lock = state.settings_lock.lock().unwrap();
        let mut reply = crate::windows::autostart::get(&state.store)?;
        reply.hotkey_errors = state.hotkeys.errors();
        Ok(reply)
    })
    .await
    .map_err(|_| Error::new("SETTINGS_IO", "读取桌面偏好设置任务中断"))?
}

async fn desktop_settings_set(
    app: App,
    state: &Host,
    patch: crate::preferences::Patch,
) -> Result<crate::preferences::SettingsReply> {
    state.ensure_not_app_restarting()?;
    let days = patch.log_retention_days;
    let hotkeys_changed = patch.hotkeys.is_some();
    let a = app.clone();
    let reply = tokio::task::spawn_blocking(move || -> Result<crate::preferences::SettingsReply> {
        let st = a.host();
        let _lock = st.settings_lock.lock().unwrap();
        st.ensure_not_app_restarting()?;
        if !cfg!(feature = "winui-embedded") && patch.launch_at_login.is_some() {
            return Err(Error::new("INSTALL_USE_SETUP", "登录启动需要签名安装版"));
        }
        let result = crate::windows::autostart::set(&st.store, patch);
        st.record(crate::safe_log::HostEvent::Settings, &result);
        let mut reply = result?;
        *st.settings.lock().unwrap() = reply.preferences.clone();
        reply.hotkey_errors = if hotkeys_changed {
            st.hotkeys.apply(&reply.preferences.hotkeys)
        } else {
            st.hotkeys.errors()
        };
        Ok(reply)
    })
    .await
    .map_err(|_| Error::new("SETTINGS_IO", "保存桌面偏好设置任务中断"))??;
    if let Some(days) = days {
        crate::safe_archive::retention(days)?;
        if crate::windows::scm::query()?.1 {
            crate::windows::service_client::call(
                crate::service_protocol::ServiceRequest::LogRetention { days },
            )
            .await?;
        }
    }
    Ok(reply)
}

// Native sessions enter here only after pipe and top-level HWND authentication.
fn sync_tray(
    app: &App,
    state: &Host,
    snapshot: Option<crate::tray_controls::Snapshot>,
    listener_ready: Option<bool>,
    delivery_ack: Option<String>,
) -> Result<()> {
    if snapshot.as_ref().is_some_and(|s| !s.valid()) {
        return Err(Error::new("INVALID_PARAMS", "托盘状态快照格式无效"));
    }
    let mut current = state.tray_state.lock().unwrap();
    if let Some(ack) = delivery_ack {
        current.acknowledge(&ack)?;
    }
    let resend = !current.listener_ready && listener_ready == Some(true);
    if let Some(ready) = listener_ready {
        current.listener_ready = ready;
    }
    if let Some(snapshot) = snapshot {
        current.sync(snapshot);
    }
    drop(current);
    if resend {
        let _ = app.native_event("network-changed", ());
    }
    crate::tray_native::refresh_if_visible(app);
    Ok(())
}

pub(super) fn tray_copy_proxy_native(
    app: &App,
    revision: &str,
    id: &str,
) -> Result<()> {
    let state = app.host();
    let copy_cmd = {
        let mut current = state.tray_state.lock().unwrap();
        current.native_busy(state.tray_native_busy());
        current.select_copy_proxy(revision, id)?
    };
    if let Some(cmd) = copy_cmd {
        crate::tray_controls::set_clipboard_text(app.clipboard_owner(), &cmd)?;
        return Ok(());
    }
    Err(Error::new("ACTION_DENIED", "该托盘菜单项不是复制代理命令项"))
}

pub(super) fn tray_select_native(app: &App, revision: String, id: String) {
    let state = app.host();
    let result: Result<()> = (|| {
        if id.len() > 128 || revision.len() > 20 {
            return Err(Error::new("INVALID_PARAMS", "托盘菜单选项标识无效"));
        }
        if id == "show" {
            show_main(app);
            return Ok(());
        }
        if id == "quit" {
            // The WinUI shell owns unsaved changes and operation confirmations.
            // An unavailable queue must not turn a request into an implicit yes.
            if state.native.disconnected() {
                quit(app.clone());
                return Ok(());
            }
            return app.native_event("native-quit-request", ());
        }
        if state.tray_native_busy() {
            return Err(Error::new("CORE_BUSY", "生命周期操作尚未完成，请查看主窗口"));
        }
        let has_main = state.native.ready() && state.tray_state.lock().unwrap().listener_ready;
        if !has_main {
            let headless_action = {
                let mut current = state.tray_state.lock().unwrap();
                current.native_busy(state.tray_native_busy());
                current.select_headless(&revision, &id)?
            };
            if let Some((token, action)) = headless_action {
                crate::tray_native::refresh_if_visible(app);
                let a = app.clone();
                tokio::spawn(async move {
                    let _guard = HeadlessTrayGuard {
                        app: a.clone(),
                        token,
                    };
                    execute_tray_action_headless(a, action).await;
                });
            } else {
                show_main(app);
            }
        } else {
            let delivery = {
                let mut current = state.tray_state.lock().unwrap();
                current.native_busy(state.tray_native_busy());
                let delivery = current.select(&revision, &id)?;
                if let Some(delivery) = &delivery {
                    if app.native_event("tray-action", delivery).is_err() {
                        current.pending = None;
                        return Err(Error::new(
                            "TRAY_DELIVERY_FAILED",
                            "无法把托盘操作交给主窗口，请在主窗口重试",
                        ));
                    }
                }
                delivery
            };
            if let Some(delivery) = delivery {
                spawn_delivery_timeout(app.clone(), delivery.delivery_id);
            } else {
                show_main(app);
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        tray_feedback(app, e);
    }
}

fn spawn_delivery_timeout(app: App, delivery_id: String) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let expired = {
            let state = app.host();
            let mut current = state.tray_state.lock().unwrap();
            if current.pending.as_deref() == Some(delivery_id.as_str()) {
                current.pending = None;
                true
            } else {
                false
            }
        };
        if expired {
            tray_feedback(
                &app,
                Error::new(
                    "TRAY_DELIVERY_TIMEOUT",
                    "主窗口未确认接收托盘操作；操作未自动重试，请在主窗口确认状态",
                ),
            );
        }
    });
}

struct HeadlessTrayGuard {
    app: App,
    token: String,
}

impl Drop for HeadlessTrayGuard {
    fn drop(&mut self) {
        let state = self.app.host();
        state.tray_state.lock().unwrap().finish_headless(&self.token);
        crate::tray_native::refresh_if_visible(&self.app);
    }
}

fn handle_hotkey_action(app: App, action: crate::hotkeys::HotkeyAction) {
    use crate::hotkeys::HotkeyAction;
    if action == HotkeyAction::ToggleWindow {
        let a = app.clone();
        let _ = app.post_ui(move || {
            let (visible, minimized) = a.host().native.visibility();
            let is_shown = visible && !minimized;
            if is_shown {
                hide_main_to_tray(&a);
            } else {
                show_main(&a);
            }
        });
        return;
    }

    tokio::spawn(async move {
        let state = app.host();
        if state.tray_native_busy() || state.lifecycle.quitting.load(Ordering::SeqCst) {
            return;
        }

        let main_ready = state.native.ready()
            && state.tray_state.lock().unwrap().listener_ready;

        if main_ready {
            if state.tray_state.lock().unwrap().pending.is_some() {
                return;
            }
            let tray_action = match action {
                HotkeyAction::ToggleWindow => unreachable!(),
                HotkeyAction::ModeRule => crate::tray_controls::Action::Mode {
                    mode: "rule".into(),
                },
                HotkeyAction::ModeGlobal => crate::tray_controls::Action::Mode {
                    mode: "global".into(),
                },
                HotkeyAction::ModeDirect => crate::tray_controls::Action::Mode {
                    mode: "direct".into(),
                },
                HotkeyAction::ToggleSystemProxy => match state.network.status().await {
                    Ok(status) => crate::tray_controls::Action::SystemProxy {
                        enabled: !status.system_proxy.enabled,
                    },
                    Err(e) => {
                        tray_feedback(&app, e);
                        return;
                    }
                },
                HotkeyAction::ToggleTun => match state.network.status().await {
                    Ok(status) => crate::tray_controls::Action::Tun {
                        enabled: !(status.tun.intent || status.tun.enabled),
                    },
                    Err(e) => {
                        tray_feedback(&app, e);
                        return;
                    }
                },
            };

            let delivered = if state.native.ready() {
                let mut current = state.tray_state.lock().unwrap();
                if current.listener_ready {
                    match current.deliver_action(tray_action.clone()) {
                        Ok(delivery) => {
                            if app.native_event("tray-action", &delivery).is_ok() {
                                Some(delivery.delivery_id)
                            } else {
                                current.pending = None;
                                None
                            }
                        }
                        Err(e) if e.code == "CORE_BUSY" => return,
                        Err(_) => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(delivery_id) = delivered {
                spawn_delivery_timeout(app.clone(), delivery_id);
            } else {
                // Never bypass the live editor's draft/busy checks on a full
                // pipe, a closed listener, or a concurrent window transition.
                tray_feedback(&app, Error::new("TRAY_DELIVERY_FAILED", "快捷键未送达，请在主窗口重试"));
            }
            return;
        }
        // Headless path: serialize via begin_headless() + state.control.lock().await before
        // reading live network status so rapid double-presses never read stale state or jitter.
        let token = {
            let mut current = state.tray_state.lock().unwrap();
            current.native_busy(state.tray_native_busy());
            if current.listener_ready || current.is_busy() { return; }
            let Some(token) = current.begin_headless() else { return; };
            token
        };
        crate::tray_native::refresh_if_visible(&app);
        let _guard = HeadlessTrayGuard {
            app: app.clone(),
            token,
        };
        match action {
            HotkeyAction::ToggleWindow => unreachable!(),
            HotkeyAction::ModeRule => {
                execute_tray_action_headless(
                    app.clone(),
                    crate::tray_controls::Action::Mode {
                        mode: "rule".into(),
                    },
                )
                .await;
            }
            HotkeyAction::ModeGlobal => {
                execute_tray_action_headless(
                    app.clone(),
                    crate::tray_controls::Action::Mode {
                        mode: "global".into(),
                    },
                )
                .await;
            }
            HotkeyAction::ModeDirect => {
                execute_tray_action_headless(
                    app.clone(),
                    crate::tray_controls::Action::Mode {
                        mode: "direct".into(),
                    },
                )
                .await;
            }
            HotkeyAction::ToggleSystemProxy => {
                execute_toggle_proxy_headless(&app, state).await;
            }
            HotkeyAction::ToggleTun => {
                execute_toggle_tun_headless(&app, state).await;
            }
        }
    });
}

pub(super) fn tray_feedback(app: &App, error: Error) {
    let state = app.host();
    state.record::<()>(crate::safe_log::HostEvent::Tray, &Err(error.clone()));
    let ready = state.tray_state.lock().unwrap().listener_ready;
    let _ = app.native_event("tray-menu-error", error.clone());
    show_main(app);
    if !ready {
        crate::windows::installed_handoff::message(&error.message);
    }
}


async fn select_file(
    app: App,
    kind: crate::windows::dialogs::Kind,
) -> Result<Option<std::path::PathBuf>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let a = app.clone();
    app.post_ui(move || {
        let _ = tx.send(a.host().native.owner()
            .and_then(|owner| crate::windows::dialogs::select(owner, kind)));
    })
    .map_err(|_| Error::new("FILE_DIALOG", "无法打开系统文件选择对话框"))?;
    rx.await
        .map_err(|_| Error::new("FILE_DIALOG", "系统文件选择对话框操作中断"))?
}

async fn document_import(
    app: App,
) -> Result<Option<crate::document_files::ImportedDocument>> {
    let path = select_file(app.clone(), crate::windows::dialogs::Kind::Import).await?;
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let result = crate::windows::dialogs::import(path);
        a.host()
            .record(crate::safe_log::HostEvent::Import, &result);
        result
    })
    .await
    .map_err(|_| Error::new("FILE_DIALOG", "导入配置文件任务中断"))?
}

async fn document_export(
    app: App,
    state: &Host,
) -> Result<crate::document_files::Saved> {
    let _guard = state.control.lock().await;
    let core = state.core.as_ref().ok_or_else(|| state.core_error.clone())?;
    let reply = core
        .request("document.get", Value::Null, Duration::from_secs(5))
        .await?;
    let saved = crate::document::AcceptedDocument::from_reply(&reply)?;
    let path = select_file(
        app.clone(),
        crate::windows::dialogs::Kind::ConfigExport(saved.format),
    )
    .await?;
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let result = crate::windows::dialogs::save_document(path, &saved);
        a.host()
            .record(crate::safe_log::HostEvent::Export, &result);
        result
    })
    .await
    .map_err(|_| Error::new("FILE_DIALOG", "导出配置文件任务中断"))?
}

async fn workspace_open(app: App) -> Result<crate::document_files::Opened> {
    tokio::task::spawn_blocking(move || {
        let state = app.host();
        let result = crate::windows::dialogs::workspace_open(&state.store);
        state.record(crate::safe_log::HostEvent::Workspace, &result);
        result
    })
    .await
    .map_err(|_| Error::new("WORKSPACE_OPEN", "打开工作目录任务中断"))?
}

async fn diagnostic(state: &Host) -> crate::diagnostics::DiagnosticReply {
    let mut reply = crate::diagnostics::DiagnosticReply::new(state.events.lock().unwrap().entries());
    match state.network.status().await {
        Ok(v) => match serde_json::to_value(v) {
            Ok(v) => reply.network(&v),
            Err(_) => reply.error("DIAGNOSTIC_FIELD_REJECTED"),
        },
        Err(e) => reply.error(&e.code),
    }
    reply.host_events = state.events.lock().unwrap().entries();
    if let Some(c) = &state.core {
        reply.from_core(&c.snapshot()).await;
    } else {
        reply.error(&state.core_error.code);
    }
    reply.history = Some(crate::safe_archive::snapshot());
    match crate::windows::service_client::call(crate::service_protocol::ServiceRequest::SafeHistory)
        .await
    {
        Ok(v) => match serde_json::from_value::<crate::safe_archive::Snapshot>(v) {
            Ok(s) if s.entries.len() <= 16 && s.entries.iter().all(crate::safe_log::valid_persistent) => {
                reply.service_history = Some(s)
            }
            _ => reply.error("DIAGNOSTIC_FIELD_REJECTED"),
        },
        Err(e) => {
            if !matches!(e.code.as_str(), "SERVICE_NOT_READY") {
                reply.error("LOG_COLLECTION_FAILED");
            }
        }
    }
    if reply
        .history
        .as_ref()
        .is_some_and(|s| s.write_failures > 0 || s.dropped > 0)
        || reply
            .service_history
            .as_ref()
            .is_some_and(|s| s.write_failures > 0 || s.dropped > 0)
    {
        reply.error("LOG_WRITE_FAILED");
    }
    reply
}

async fn diagnostics_get(
    state: &Host,
) -> Result<crate::diagnostics::DiagnosticReply> {
    Ok(diagnostic(state).await)
}

async fn diagnostics_export(
    app: App,
    state: &Host,
) -> Result<crate::document_files::Saved> {
    let path = select_file(app.clone(), crate::windows::dialogs::Kind::DiagnosticExport).await?;
    if path.is_none() {
        return Ok(crate::document_files::Saved { saved: false });
    }
    let mut reply = diagnostic(state).await;
    reply.bound_export();
    let bytes = serde_json::to_vec_pretty(&reply)
        .map_err(|_| Error::new("DIAGNOSTIC_FIELD_REJECTED", "无法序列化安全诊断报告"))?;
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let result = crate::windows::dialogs::save(path, &bytes, 1024 * 1024);
        a.host()
            .record(crate::safe_log::HostEvent::Diagnostics, &result);
        result
    })
    .await
    .map_err(|_| Error::new("FILE_DIALOG", "导出诊断报告任务中断"))?
}

pub(super) fn prepare_uac_window(app: &App) {
    // The owner is already bound to the authenticated child by native_ready.
    show_main(app);
}

pub(super) fn show_main(app: &App) {
    crate::tray_native::hide(app);
    let _ = app.host().native.present(true);
}

pub(crate) fn refresh_shell_icons() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
        SHChangeNotify(
            SHCNE_ASSOCCHANGED as i32,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
}

async fn apply_proxy_set_locked(state: &Host, enabled: bool) -> Result<()> {
    state.ensure_not_app_restarting()?;
    let id = state.events.lock().unwrap().begin("proxy.set");
    let started = std::time::Instant::now();
    let r: Result<()> = async {
        state.network.proxy_set(enabled).await?;
        if !cfg!(feature = "winui-embedded") { return Ok(()); }
        let _intent = state.settings_lock.lock().unwrap();
        crate::preferences::set_intent(&state.store, Some(enabled), None).map_err(|_| {
            Error::new(
                "NETWORK_INTENT_PENDING",
                "网络状态已提交，但开启意图未能保存；请重试保存，当前网络未被撤销",
            )
        })?;
        Ok(())
    }
    .await;
    state.events.lock().unwrap().operation(
        crate::safe_log::HostEvent::Proxy,
        "proxy.set",
        id,
        crate::log_context::Phase::Complete,
        r.as_ref().err().map(|e| e.code.as_str()),
        started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        r.as_ref().err().map(|_| id),
    );
    r
}

async fn apply_tun_set_locked(app: &App, state: &Host, enabled: bool) -> Result<()> {
    state.ensure_not_app_restarting()?;
    // Reject unsupported launch paths before entering the TUN state machine:
    // a failed handover can legitimately restore the system proxy on installed builds.
    if !cfg!(feature = "winui-embedded") {
        return Err(Error::new("INSTALL_USE_SETUP", "TUN 需要签名安装版"));
    }
    if enabled { crate::windows::security::require_installed()?; }
    let id = state.events.lock().unwrap().begin("tun.set");
    let started = std::time::Instant::now();
    let r: Result<()> = async {
        let off_intent = if !enabled {
            let _intent = state.settings_lock.lock().unwrap();
            crate::preferences::set_intent(&state.store, None, Some(false)).map_err(|_| {
                Error::new(
                    "NETWORK_INTENT_PENDING",
                    "TUN关闭意图未能保存；已继续尝试真实清理，请重试保存",
                )
            })
        } else {
            Ok(())
        };
        state.network.tun_set(enabled).await?;
        off_intent?;
        if enabled {
            let _intent = state.settings_lock.lock().unwrap();
            crate::preferences::set_intent(&state.store, None, Some(true)).map_err(|_| {
                Error::new(
                    "NETWORK_INTENT_PENDING",
                    "网络状态已提交，但开启意图未能保存；请重试保存，当前网络未被撤销",
                )
            })?;
        }
        Ok(())
    }
    .await;
    if r.is_ok() || !enabled {
        software_updates::set_startup_tun_pending(app, false);
    }
    state.events.lock().unwrap().operation(
        crate::safe_log::HostEvent::Tun,
        "tun.set",
        id,
        crate::log_context::Phase::Complete,
        r.as_ref().err().map(|e| e.code.as_str()),
        started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        r.as_ref().err().map(|_| id),
    );
    r
}

async fn execute_toggle_proxy_headless(app: &App, state: &Host) {
    let outcome: Result<bool> = {
        let _control = state.control.lock().await;
        match state.network.status().await {
            Ok(status) => {
                let target = !status.system_proxy.enabled;
                apply_proxy_set_locked(state, target).await.map(|()| target)
            }
            Err(e) => Err(e),
        }
    };
    match outcome {
        Ok(enabled) => {
            state
                .tray_state
                .lock()
                .unwrap()
                .apply_headless_result(&crate::tray_controls::Action::SystemProxy { enabled });
            let _ = app.native_event("network-changed", ());
        }
        Err(e) => tray_feedback(app, e),
    }
}

async fn execute_toggle_tun_headless(app: &App, state: &Host) {
    let outcome: Result<bool> = {
        let _tun = state.tun_intent.lock().await;
        let _control = state.control.lock().await;
        match state.network.status().await {
            Ok(status) => {
                let target = !(status.tun.intent || status.tun.enabled);
                apply_tun_set_locked(app, state, target)
                    .await
                    .map(|()| target)
            }
            Err(e) => Err(e),
        }
    };
    match outcome {
        Ok(enabled) => {
            state
                .tray_state
                .lock()
                .unwrap()
                .apply_headless_result(&crate::tray_controls::Action::Tun { enabled });
            let _ = app.native_event("network-changed", ());
        }
        Err(e) => tray_feedback(app, e),
    }
}

async fn execute_tray_action_headless(app: App, action: crate::tray_controls::Action) {
    use crate::tray_controls::Action;
    let state = app.host();
    let result: Result<()> = match &action {
        Action::SystemProxy { enabled } => {
            let _control = state.control.lock().await;
            apply_proxy_set_locked(state, *enabled).await
        }
        Action::Tun { enabled } => {
            let _tun = state.tun_intent.lock().await;
            let _control = state.control.lock().await;
            apply_tun_set_locked(&app, state, *enabled).await
        }
        Action::RestartCore => restart_kernel(&app, state).await,
        Action::RestartApp => restart_app(app.clone()),
        Action::CopyProxyEnv { shell } => {
            let (http_port, socks_port) = {
                let ts = state.tray_state.lock().unwrap();
                (ts.snapshot.http_port, ts.snapshot.socks_port)
            };
            crate::tray_controls::format_proxy_env(shell, http_port, socks_port)
                .ok_or_else(|| Error::new("INVALID_PARAMS", "不支持的终端类型"))
                .and_then(|cmd| crate::tray_controls::set_clipboard_text(app.clipboard_owner(), &cmd))
        }
        Action::Quit => {
            quit(app.clone());
            Ok(())
        }
        Action::Mode { mode } => apply_headless_document_change(&app, state, |doc| {
            let first_group = doc
                .get("kernel")
                .and_then(|k| k.get("groups"))
                .and_then(Value::as_array)
                .and_then(|gs| gs.first())
                .and_then(|g| g.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(client) = doc.get_mut("client").and_then(Value::as_object_mut) {
                client.insert("mode".into(), Value::String(mode.clone()));
                if mode == "global"
                    && client
                        .get("global_group")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
                {
                    if let Some(first) = first_group {
                        client.insert("global_group".into(), Value::String(first));
                    }
                }
                true
            } else {
                false
            }
        })
        .await,
        Action::Member {
            group,
            member,
            unpin,
        } => apply_headless_document_change(&app, state, |doc| {
            if let Some(gs) = doc
                .get_mut("kernel")
                .and_then(|k| k.get_mut("groups"))
                .and_then(Value::as_array_mut)
            {
                if let Some(g) = gs
                    .iter_mut()
                    .find(|g| g.get("name").and_then(Value::as_str) == Some(group.as_str()))
                    .and_then(Value::as_object_mut)
                {
                    let gtype = g.get("type").and_then(Value::as_str).unwrap_or("");
                    if *unpin {
                        g.remove("fixed");
                    } else if matches!(gtype, "smart" | "url-test" | "fallback" | "load-balance") {
                        g.insert("fixed".into(), Value::String(member.clone()));
                    } else if gtype == "select" {
                        g.insert("selected".into(), Value::String(member.clone()));
                    } else {
                        return false;
                    }
                    return true;
                }
            }
            false
        })
        .await,
    };
    match result {
        Ok(()) => {
            state
                .tray_state
                .lock()
                .unwrap()
                .apply_headless_result(&action);
            let _ = app.native_event("network-changed", ());
        }
        Err(e) => {
            tray_feedback(&app, e);
        }
    }
}

async fn apply_headless_document_change(
    app: &App,
    state: &Host,
    mutate: impl FnOnce(&mut Value) -> bool,
) -> Result<()> {
    let _control = state.control.lock().await;
    state.ensure_not_app_restarting()?;
    let core = state.core.as_ref().ok_or_else(|| state.core_error.clone())?;
    let reply = core
        .request("document.get", Value::Null, Duration::from_secs(5))
        .await?;
    let saved = crate::document::AcceptedDocument::from_reply(&reply)?;
    if saved.format != crate::document::DocumentFormat::Json {
        show_main(app);
        return Err(Error::new(
            "TRAY_REQUIRES_WINDOW",
            "当前配置格式需要在主窗口中修改，已打开主窗口",
        ));
    }
    let mut doc: Value = serde_json::from_str(&saved.text)
        .map_err(|_| Error::new("INVALID_PARAMS", "无法解析当前配置文档"))?;
    if !mutate(&mut doc) {
        show_main(app);
        return Err(Error::new(
            "INVALID_PARAMS",
            "无法应用托盘变更，已打开主窗口",
        ));
    }
    let text = serde_json::to_string_pretty(&doc)
        .map_err(|_| Error::new("INVALID_PARAMS", "无法序列化配置文档"))?;
    let params = serde_json::json!({"text": text, "format": "json"});
    state
        .network
        .core_mutation("document.apply", params, Duration::from_secs(15))
        .await?;
    Ok(())
}

fn hide_main_to_tray(app: &App) {
    if let Err(e) = close_to_tray(app) {
        tray_feedback(app, e);
    }
}

// Tray operations run on the Win32 UI thread; never strand an invisible window
// when Explorer refuses the tray icon.
fn close_to_tray(app: &App) -> Result<()> {
    let state = app.host();
    if !state.lifecycle.admit_close_window() {
        show_main(app);
        return Ok(());
    }
    crate::tray_lifecycle::hide_or_minimize(
        ensure_tray(app),
        || {
            crate::tray_native::hide(app);
            state.native.present(false)
        },
        || state.native.minimize(),
    )
}

// Fixed installed-current-image relaunch only. Never force-kill core or release
// the singleton lock if `control.lock()` times out or `prepare_app_restart` fails!
fn restart_app(app: App) -> Result<()> {
    let state = app.host();
    state.ensure_not_app_restarting()?;
    if !cfg!(feature = "winui-embedded") {
        return Err(Error::new("INSTALL_RELAUNCH", "免安装版请先退出，再手动打开 Kat.exe"));
    }
    let _tun = state.tun_intent.try_lock().map_err(|_| Error::new("CORE_BUSY", "请先完成 TUN 操作"))?;
    if let Err(e) = state.lifecycle.begin_restart_app() {
        show_main(&app);
        return Err(e);
    }
    let admitted = (|| {
        let _settings = state
            .settings_lock
            .try_lock()
            .map_err(|_| Error::new("CORE_BUSY", "桌面设置尚未保存完成，请稍后重启应用"))?;
        crate::preferences::intent(&state.store)?;
        crate::windows::update_handoff::ensure_start_allowed()
    })();
    if let Err(e) = admitted {
        state.lifecycle.app_restarting.store(false, Ordering::SeqCst);
        show_main(&app);
        return Err(e);
    }
    drop(_tun); // app_restarting now excludes further intent mutations.
    let _ = app.native_event("app-restarting", true);
    tokio::spawn(async move {
        let state = app.host();
        let result = async {
            let _control = tokio::time::timeout(Duration::from_secs(3), state.control.lock())
                .await
                .map_err(|_| {
                    Error::new(
                        "CORE_BUSY",
                        "原生网络操作尚未完成，已取消应用重启并保留当前会话",
                    )
                })?;
            // Reuse the installed-image handoff: the successor proves ready
            // before cleanup and cannot touch the network until THIS parent
            // exits. Dropping an uncommitted Pending cancels it on every error.
            let mut next = tokio::task::spawn_blocking(|| {
                #[cfg(feature = "winui-embedded")]
                crate::winui_bundle::verify_host()?;
                crate::windows::installed_handoff::prepare()
            }).await.map_err(|_| Error::new("INSTALL_RELAUNCH", "重启准备任务中断"))??;
            crate::windows::update_handoff::ensure_start_allowed()?;
            crate::lifecycle::prepare_app_restart(state.network.as_ref()).await?;
            next.commit()?;
            state.lifecycle.quitting.store(true, Ordering::SeqCst);
            state.update_listener_stop.store(true, Ordering::SeqCst);
            state.hotkeys.shutdown();
            crate::safe_archive::flush();
            app.finish();
            Ok(())
        }
        .await;
        state.record(crate::safe_log::HostEvent::Core, &result);
        if let Err(e) = result {
            state.lifecycle.app_restarting.store(false, Ordering::SeqCst);
            let _ = app.native_event("app-restarting", false);
            let _ = app.native_event("app-restart-failed", e);
            let _ = app.native_event("network-changed", ());
            show_main(&app);
        }
    });
    Ok(())
}

fn quit(app: App) {
    let state = app.host();
    match state.lifecycle.begin_quit() {
        QuitAdmission::ShowMainBlocked => {
            show_main(&app);
            return;
        }
        QuitAdmission::AlreadyQuitting => return,
        QuitAdmission::Admitted => {}
    }
    tokio::spawn(async move {
        let state = app.host();
        let _control = state.control.lock().await;
        if state.lifecycle.app_restarting.load(Ordering::SeqCst) {
            state.lifecycle.quitting.store(false, Ordering::SeqCst);
            return;
        }
        let result = crate::lifecycle::quit(state.network.as_ref()).await;
        state.record(crate::safe_log::HostEvent::Quit, &result);
        crate::safe_log::component(
            "component.exited",
            crate::log_context::Component::Gui,
            "quit",
            crate::log_context::Phase::Exit,
            result.as_ref().err().map(|e| e.code.as_str()),
            None,
        );
        if let Err(e) = result {
            state.lifecycle.quitting.store(false, Ordering::SeqCst);
            let _ = app.native_event(
                "network-recovery-required",
                crate::tun_diagnostics::safe_event(&e),
            );
            show_main(&app);
            return;
        }
        // No in-flight preference transaction may re-register a hotkey after
        // shutdown or leave a half-written login preference on normal exit.
        {
            let _settings = state.settings_lock.lock().unwrap();
            state.hotkeys.shutdown();
        }
        state.update_listener_stop.store(true, Ordering::SeqCst);
        crate::safe_archive::flush();
        app.finish();
    });
}

fn window_action(app: App, action: String) -> Result<()> {
    match action.as_str() {
        "backdrop-light" | "backdrop-dark" => {
            app.host().tray_state.lock().unwrap().theme(
                if action == "backdrop-dark" { "dark" } else { "light" },
            );
            crate::tray_native::refresh_if_visible(&app);
        }
        "close-to-tray" | "close" => {
            if action == "close" && app.host().settings.lock().unwrap().close_action
                == crate::preferences::CloseAction::Quit
            {
                quit(app);
            } else {
                return close_to_tray(&app);
            }
        }
        "show" => show_main(&app),
        "quit" => quit(app),
        "restart-app" => return restart_app(app),
        _ => return Err(Error::new("ACTION_DENIED", "不支持的窗口操作")),
    }
    Ok(())
}

pub fn run() {
    let installed_handoff = std::env::args().nth(1).as_deref() == Some("--installed-handoff");
    let autostart_launch = std::env::args().skip(1).any(|a| a == "--autostart");
    match crate::windows::installed_handoff::receive() {
        Ok(true) => {}
        Ok(false) => return,
        Err(_) => {
            crate::windows::installed_handoff::message(
                "网络服务已安装，但自动打开已安装版失败。原窗口若仍在运行会予以保留；否则请从开始菜单打开 Kat（不要以管理员运行）。",
            );
            return;
        }
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
    let started = runtime.is_ok_and(|runtime| {
        let result = {
            let _entered = runtime.enter();
            run_session(&runtime, installed_handoff, autostart_launch)
        };
        // Network shutdown has already committed before the pump returns.
        // Do not wait indefinitely on a blocking UI-disconnect warning dialog.
        runtime.shutdown_background();
        result.is_ok()
    });
    if !started {
        crate::windows::installed_handoff::message(
            "Kat 窗口初始化失败，请以普通用户身份从完整的应用目录重新打开 Kat。",
        );
    }
}

fn run_session(
    runtime: &tokio::runtime::Runtime,
    installed_handoff: bool,
    autostart_launch: bool,
) -> Result<()> {
    if let Err(e) = crate::windows::identity::require_normal_user() {
        if e.code == "GUI_ELEVATED" {
            crate::windows::identity::leave_elevated_launch();
        }
        return Err(e);
    }
    crate::windows::update_handoff::ensure_start_allowed()?;
    let instance = match crate::windows::identity::single_instance() {
        Ok(i) => i,
        Err(e) if e.code == "ALREADY_RUNNING" => {
            crate::windows::identity::wake_existing();
            if installed_handoff {
                crate::windows::installed_handoff::message(
                    "网络服务已安装，但另一 Kat 实例占用了当前用户入口。请先退出其它 Kat 窗口，再从开始菜单打开已安装版；不会启动第二个网络控制器。",
                );
            }
            std::process::exit(0);
        }
        Err(e) => return Err(e),
    };
    // Arm activation before slow installed-image and cache verification.
    let wake_event = crate::windows::identity::create_wake_event();
    #[cfg(feature = "winui-embedded")]
    crate::winui_bundle::verify_host()?;
    let (window, ui) = win32_ui::Window::create()?;
    let workspace = crate::windows::identity::workspace()?;
    let store = crate::user_store::Store::new(workspace.clone())?;
    let updates = software_updates::State::new(&store)?;
    let loaded = crate::preferences::load(&store);
    let settings_error = loaded.as_ref().err().cloned();
    let settings = loaded.unwrap_or_default();
    crate::safe_archive::init_user(&store, settings.log_retention_days);
    // The portable developer build must not replay or replace a signed
    // installation's network intent, autostart registration or update resume.
    let intent = if cfg!(feature = "winui-embedded") {
        crate::preferences::intent(&store)
    } else { Ok(crate::preferences::NetworkIntent::default()) };
    let intent_error = intent.as_ref().err().cloned();
    let last = intent.unwrap_or_default();
    let (core, core_error) = runtime.block_on(async {
        let result = async {
            Supervisor::spawn_fixed(&crate::supervisor::sibling_core()?, &workspace).await
        }
        .await;
        match result {
            Ok(c) => (Some(c), Error::new("CORE_UNAVAILABLE", "本地内核当前不可用")),
            Err(e) => (None, e),
        }
    });
    let network = Arc::new(NetworkController::new(workspace, core.clone())?);
    let events = network.events.clone();
    let n = network.clone();
    let should_show = installed_handoff
        || crate::preferences::initially_visible(
            &settings,
            autostart_launch,
            settings_error.is_some() || intent_error.is_some() || core.is_none(),
        );
    let (native, output) = native_ui::Bridge::new(should_show);
    let worker = runtime.handle().clone();
    let app: App = Arc::new_cyclic(|weak: &std::sync::Weak<AppContext>| {
        let hk_app = weak.clone();
        let hotkeys = crate::hotkeys::HotkeyManager::new(move |action| {
            // RegisterHotKey uses a dedicated native message thread.
            let _entered = worker.enter();
            if let Some(app) = hk_app.upgrade() { handle_hotkey_action(app, action); }
        });
        let host = Host {
            tray_state: std::sync::Mutex::new(crate::tray_controls::MenuState::default()),
            core: core.clone(),
            core_error,
            network: network.clone(),
            lifecycle: LifecycleFlags::new(),
            update_listener_stop: Arc::new(AtomicBool::new(false)),
            events: events.clone(),
            settings: std::sync::Mutex::new(settings.clone()),
            settings_lock: std::sync::Mutex::new(()),
            native,
            control: tokio::sync::Mutex::new(()),
            tun_intent: tokio::sync::Mutex::new(()),
            starting: AtomicBool::new(true),
            store,
            hotkeys,
            _instance: instance,
        };
        AppContext { host, updates, ui }
    });
    let handle = app.clone();
    let quit_weak = Arc::downgrade(&app);
    network.set_quit_notice(move |waiting| {
        let Some(quit_handle) = quit_weak.upgrade() else { return; };
        let _ = quit_handle.native_event("quit-cleanup-pending", waiting);
        if waiting {
            show_main(&quit_handle);
        }
    });
    let monitor_handle = handle.clone();
    tokio::spawn(network.clone().monitor(move |e| {
        let _ = monitor_handle.native_event(
            "network-recovery-required",
            crate::tun_diagnostics::safe_event(&e),
        );
        let _ = monitor_handle.native_event("network-changed", ());
    }));
    if let Some(c) = core.clone() {
        let e = events.clone();
        tokio::spawn(async move {
            let (mut instance, mut after) = (0u64, 0u64);
            let mut changes = c.life();
            loop {
                changes.borrow_and_update();
                let child = c.snapshot();
                let mut life = child.life();
                if matches!(*life.borrow(), Life::Exited(_)) {
                    if !child.same_instance(&c.snapshot()) {
                        continue;
                    }
                    if changes.changed().await.is_err() {
                        break;
                    }
                    continue;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {},
                    r = life.changed() => { if r.is_err() { break; } continue; }
                }
                if c.in_transition()
                    || child.update_pending()
                    || !child.same_instance(&c.snapshot())
                    || matches!(*life.borrow(), Life::Exited(_))
                {
                    continue;
                }
                let result = async {
                    let v = child
                        .request(
                            "logs.get",
                            serde_json::json!({"instance": instance, "after": after, "limit": 500}),
                            Duration::from_secs(3),
                        )
                        .await?;
                    let current = v["instance"]
                        .as_u64()
                        .ok_or_else(|| Error::new("CORE_LOGS_REJECTED", "缺少内核日志实例号"))?;
                    let entries = crate::safe_log::core_entries(&v)
                        .map_err(|_| Error::new("CORE_LOGS_REJECTED", "内核安全日志格式无效"))?;
                    if current != instance {
                        instance = current;
                        after = 0;
                    }
                    for entry in entries {
                        if entry.seq > after {
                            after = entry.seq;
                            crate::safe_archive::enqueue(&entry);
                        }
                    }
                    Ok::<(), Error>(())
                }
                .await;
                if let Err(err) = result {
                    if !c.in_transition()
                        && !child.update_pending()
                        && child.same_instance(&c.snapshot())
                        && !matches!(*life.borrow(), Life::Exited(_))
                        && !matches!(
                            err.code.as_str(),
                            "CORE_EXITED"
                                | "CORE_UPDATE_IN_PROGRESS"
                                | "CORE_MUTATION_UNCERTAIN"
                        )
                    {
                        e.lock()
                            .unwrap()
                            .record(crate::safe_log::HostEvent::Diagnostics, Some("LOG_COLLECTION_FAILED"));
                    }
                }
            }
        });
    }
    let retention_days = settings.log_retention_days;
    tokio::spawn(async move {
        if crate::windows::scm::query().is_ok_and(|(_, running, _)| running) {
            let _ = crate::windows::service_client::call(
                crate::service_protocol::ServiceRequest::LogRetention {
                    days: retention_days,
                },
            )
            .await;
        }
    });
    let _ = app.host().hotkeys.apply(&settings.hotkeys);
    if let Some(c) = &app.host().core {
        let c = c.clone();
        let mut life = c.life();
        tokio::spawn(async move {
            loop {
                if matches!(*life.borrow(), Life::Exited(_)) {
                    let state = handle.host();
                    let _control = state.control.lock().await;
                    if state.lifecycle.allow_crash_recovery()
                        && matches!(*c.life().borrow(), Life::Exited(_))
                    {
                        let original = match c.life().borrow().clone() {
                            Life::Exited(e) => Some(e),
                            _ => None,
                        };
                        let recovered = if n.has_owned_tun_session() {
                            n.recover_failed_core().await
                        } else {
                            n.cleanup().await
                        };
                        if let Some(e) = original {
                            let _ = handle.native_event(
                                "network-recovery-required",
                                crate::tun_diagnostics::safe_event(&e),
                            );
                        }
                        if let Err(e) = recovered {
                            state.record::<()>(
                                crate::safe_log::HostEvent::Recovery,
                                &Err(e.clone()),
                            );
                            let _ = handle.native_event(
                                "network-recovery-required",
                                crate::tun_diagnostics::safe_event(&e),
                            );
                        }
                        let _ = handle.native_event("network-changed", ());
                    }
                }
                if life.changed().await.is_err() {
                    break;
                }
            }
        });
    }
    app.host()
        .events
        .lock()
        .unwrap()
        .record(crate::safe_log::HostEvent::Started, None);
    crate::safe_log::component(
        "component.started",
        crate::log_context::Component::Gui,
        "startup",
        crate::log_context::Phase::Commit,
        None,
        None,
    );
    let (window_ready_tx, window_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let startup_settings_err = settings_error.clone();
    let startup_intent_err = intent_error.clone();
    let a = app.clone();
    tokio::spawn(async move {
        let state = a.host();
        let _control = state.control.lock().await;
        // Do not replay network intent, consume update-resume or confirm a
        // new install if unpack, authenticated handshake or shell init fails.
        if window_ready_rx.await.is_err() || state.ensure_not_app_restarting().is_err() {
            state.starting.store(false, Ordering::SeqCst);
            return;
        }
        crate::safe_log::component(
            "component.ready",
            crate::log_context::Component::Gui,
            "startup",
            crate::log_context::Phase::Complete,
            None,
            None,
        );
        let result = if let Some(e) = startup_settings_err.or(startup_intent_err) {
            Err(e)
        } else if let Some(c) = &state.core {
            if let Err(e) = c.hello().await {
                c.shutdown().await;
                Err(e)
            } else {
                // The unpacked Kat.exe is not the registered login image.
                // Never move a user's existing Run entry to the dev copy.
                let migration = if cfg!(feature = "winui-embedded") {
                    let _settings = state.settings_lock.lock().unwrap();
                    crate::windows::autostart::migrate_owned(&state.store)
                } else {
                    Ok(())
                };
                let recovery = match migration {
                    Ok(()) => {
                        crate::lifecycle::trace("startup.cleanup", state.network.cleanup())
                            .await
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = recovery {
                    Err(e)
                } else {
                    match if cfg!(feature = "winui-embedded") { software_updates::keep_core_stopped(&state.store) } else { Ok(false) } {
                        Ok(true) => Ok(false),
                        Ok(false) => {
                            crate::lifecycle::startup_base(
                                state.network.as_ref(),
                                crate::preferences::startup_plan(last),
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    }
                }
            }
        } else {
            Err(state.core_error.clone())
        };
        let need_tun = matches!(result, Ok(true));
        if !need_tun {
            state.record(crate::safe_log::HostEvent::Startup, &result);
        }
        // Publish this before releasing control: an explicit Off racing the
        // first frame must win over any later restore (including after UAC).
        if need_tun {
            software_updates::set_startup_tun_pending(&a, true);
        }
        state.starting.store(false, Ordering::SeqCst);
        drop(_control);
        if state.ensure_not_app_restarting().is_err() { return; }
        if let Err(e) = &result {
            let _ = a.native_event(
                "network-recovery-required",
                crate::tun_diagnostics::safe_event(e),
            );
            show_main(&a);
        }
        let _ = a.native_event("network-changed", ());
        crate::tray_native::refresh_if_visible(&a);
        if cfg!(feature = "winui-embedded") { let _ = software_updates::confirm_install(a.clone()); }
    });
    if installed_handoff {
        refresh_shell_icons();
    }
    if let Ok(wake_ev) = wake_event {
        let wake_app = app.clone();
        std::thread::spawn(move || {
            while crate::windows::identity::wait_wake_event(&wake_ev) {
                show_main(&wake_app);
            }
        });
    }
    let session = tokio::spawn(native_ui::run(app.clone(), output, window_ready_tx));
    window.pump(&app);
    if !app.host().native.disconnected() {
        // The pump exits on committed cleanup, not on receipt of the exit
        // event by WinUI. Give its writer and the contained child a bounded
        // chance to finish before runtime/job teardown.
        runtime.block_on(async { let _ = tokio::time::timeout(Duration::from_secs(2), session).await; });
    }
    if !app.host().native.initialized() && !app.host().lifecycle.app_restarting.load(Ordering::SeqCst) {
        return Err(Error::new("UI_SPAWN", "主窗口未能完成初始化"));
    }
    Ok(())
}
