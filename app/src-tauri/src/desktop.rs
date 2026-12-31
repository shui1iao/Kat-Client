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
use tauri::{tray::TrayIconBuilder, Emitter, Manager};

#[derive(Clone, Copy)]
enum FirstSurface { Verified, Solid(bool) }

pub(super) struct Host {
    pub(super) tray_state: std::sync::Mutex<crate::tray_controls::MenuState>,
    tray: std::sync::Mutex<Option<tauri::tray::TrayIcon>>,
    core: Option<Supervisor>,
    core_error: Error,
    network: Arc<NetworkController>,
    pub(super) lifecycle: Arc<LifecycleFlags>,
    quit_check: std::sync::Mutex<QuitCheck>,
    pub(super) update_listener_stop: Arc<AtomicBool>,
    events: Arc<std::sync::Mutex<crate::safe_log::Ring>>,
    settings: std::sync::Mutex<crate::preferences::DesktopPreferences>,
    settings_lock: Arc<std::sync::Mutex<()>>,
    window_memory: std::sync::Mutex<crate::window_geometry::Persistence>,
    pending_maximize: AtomicBool,
    pending_reveal: AtomicBool,
    first_surface: std::sync::Mutex<Option<FirstSurface>>,
    retry_first_load: AtomicBool,
    control: tokio::sync::Mutex<()>,
    store: crate::user_store::Store,
    main_hidden: std::sync::Mutex<Option<bool>>,
    tray_hidden: AtomicBool,
    creating_main: AtomicBool,
    hotkeys: crate::hotkeys::HotkeyManager,
    _instance: std::sync::Mutex<Option<crate::windows::identity::Handle>>,
}

impl Host {
    fn record<T>(&self, event: crate::safe_log::HostEvent, result: &Result<T>) {
        self.events
            .lock()
            .unwrap()
            .record(event, result.as_ref().err().map(|e| e.code.as_str()));
    }
    fn explicit_core_started(&self) {
        let result = crate::update_store::resume::explicit_start(&self.store);
        if result.is_err() { self.record(crate::safe_log::HostEvent::Recovery, &result); }
    }
    pub(super) fn tray_native_busy(&self) -> bool {
        self.lifecycle.tray_native_busy()
    }
    fn ensure_not_app_restarting(&self) -> Result<()> {
        self.lifecycle.ensure_not_app_restarting()
    }
}

#[tauri::command]
async fn core_request(
    state: tauri::State<'_, Host>,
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
    let timeout = crate::protocol::public_request_timeout(&method, &params);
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
    if method == "core.start" && result.is_ok() { state.explicit_core_started(); }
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

#[tauri::command]
async fn update_recover(app: tauri::AppHandle) -> Result<()> {
    software_updates::recover(&app).await
}
#[tauri::command]
fn update_state(app: tauri::AppHandle) -> software_updates::View {
    software_updates::view(&app)
}
#[tauri::command]
fn update_check(app: tauri::AppHandle) -> Result<()> {
    software_updates::check(app, true)
}
#[tauri::command]
fn update_download(app: tauri::AppHandle, offer: String, task_id: Option<String>) -> Result<String> {
    software_updates::download(app, offer, task_id.as_deref())
}
#[tauri::command]
fn update_install(app: tauri::AppHandle, offer: String, task_id: Option<String>, automatic: Option<bool>) -> Result<String> {
    software_updates::install(&app, &offer, task_id.as_deref(), automatic.unwrap_or(false))
}
#[tauri::command]
fn update_cancel(app: tauri::AppHandle, offer: String, task_id: Option<String>) -> Result<()> {
    software_updates::cancel(&app, &offer, task_id.as_deref())
}
#[tauri::command]
async fn update_settings(app: tauri::AppHandle, auto_check: bool) -> Result<()> {
    tokio::task::spawn_blocking(move || software_updates::settings(&app, auto_check))
        .await
        .map_err(|_| Error::new("SETTINGS_IO", "更新设置保存任务被中断"))?
}
#[tauri::command]
fn update_handoff_reply(app: tauri::AppHandle, nonce: String, accepted: bool) -> Result<()> {
    software_updates::answer(&app, &nonce, accepted)
}
#[tauri::command]
fn update_dismiss(app: tauri::AppHandle) {
    software_updates::dismiss(&app)
}

// Called under control. A failed probe leaves copy disabled; neither an old
// core's reply nor a late native reply may replace a main-window snapshot.
async fn confirm_hidden_ports(app: &tauri::AppHandle, state: &Host) {
    if app.get_webview_window("main").is_some() {
        return;
    }
    let Some(core) = &state.core else { return };
    let Some(identity) = core.transport_identity() else { return };
    let Ok(status) = core.request("status", Value::Null, Duration::from_secs(5)).await else { return };
    let network = state.network.status().await.ok();
    if app.get_webview_window("main").is_some() {
        return;
    }
    let changed = {
        let mut tray = state.tray_state.lock().unwrap();
        if core.transport_identity() != Some(identity) { return; }
        let before = tray.revision();
        if tray.seed_hidden_ports(&status, network.map(|n| n.service.installed)) {
            state.network.project_tray(&mut tray);
        }
        tray.revision() != before
    };
    if changed {
        crate::tray_native::refresh_if_visible(app);
    }
}

async fn restart_kernel(app: &tauri::AppHandle, state: &Host) -> Result<()> {
    let _reset = state.lifecycle.begin_restart_kernel()?;
    let _ = app.emit("kernel-restarting", true);
    let result = async {
        let _control = state.control.lock().await;
        state.ensure_not_app_restarting()?;
        if state.lifecycle.quitting.load(Ordering::SeqCst)
            || state.lifecycle.installing.load(Ordering::SeqCst)
        {
            return Err(Error::new("CORE_BUSY", "应用退出或安装正在进行中"));
        }
        let intent = crate::preferences::intent(&state.store)?;
        if state.tray_state.lock().unwrap().invalidate_hidden_ports() {
            crate::tray_native::refresh_if_visible(app);
        }
        let result = crate::lifecycle::restart(state.network.as_ref(), intent).await;
        if result.is_ok() { state.explicit_core_started(); }
        // A failed TUN activation can leave a confirmed, running base proxy.
        if result.is_ok() || crate::lifecycle::StartupOps::tun_failure_preserves_base(state.network.as_ref()) {
            confirm_hidden_ports(app, state).await;
        }
        result
    }
    .await;
    state.record(crate::safe_log::HostEvent::Core, &result);
    let _ = app.emit("kernel-restarting", false);
    let _ = app.emit("network-changed", ());
    result
}

#[tauri::command]
async fn core_restart(app: tauri::AppHandle, state: tauri::State<'_, Host>) -> Result<()> {
    restart_kernel(&app, &state).await
}

#[tauri::command]
async fn network_status(
    app: tauri::AppHandle,
    state: tauri::State<'_, Host>,
) -> Result<NetworkStatus> {
    sync_main_window_visibility(&app, false);
    state.network.status().await
}

#[tauri::command]
async fn lan_addresses() -> Result<Vec<String>> {
    tokio::task::spawn_blocking(crate::lan::addresses)
        .await
        .map_err(|_| Error::new("ADAPTER_QUERY", "查询局域网地址任务中断"))?
}

#[tauri::command]
async fn system_proxy_set(app: tauri::AppHandle, state: tauri::State<'_, Host>, enabled: bool) -> Result<NetworkStatus> {
    let _control = state.control.lock().await;
    apply_proxy_set_locked(&app, &state, enabled, false).await
}

// tun_set releases operation before its caller resumes. Re-read the controller
// under the menu lock so an older command result cannot undo a monitor update.
pub(super) fn refresh_tun_tray(app: &tauri::AppHandle, state: &Host) {
    let changed = {
        let mut tray = state.tray_state.lock().unwrap();
        state.network.project_tray(&mut tray)
    };
    if changed { crate::tray_native::refresh_if_visible(app); }
}

#[tauri::command]
async fn tun_set(
    app: tauri::AppHandle,
    state: tauri::State<'_, Host>,
    enabled: bool,
) -> Result<NetworkStatus> {
    let _control = state.control.lock().await;
    state.ensure_not_app_restarting()?;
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
        let result = state.network.tun_set(enabled).await;
        refresh_tun_tray(&app, &state);
        let status = result?;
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

#[tauri::command]
async fn network_service_install(_state: tauri::State<'_, Host>) -> Result<NetworkStatus> {
    Err(Error::new(
        "INSTALL_USE_SETUP",
        "请使用 Kat Setup 安装或更新；新版支持安全交接，旧版首次升级需正常退出",
    ))
}

#[tauri::command]
async fn network_service_uninstall(state: tauri::State<'_, Host>) -> Result<NetworkStatus> {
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
    let r = state.network.install(true, &state.store).await;
    state.record(crate::safe_log::HostEvent::Service, &r);
    r
}

#[tauri::command]
async fn desktop_settings_get(app: tauri::AppHandle) -> Result<crate::preferences::SettingsReply> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<Host>();
        let _lock = state.settings_lock.lock().unwrap();
        let mut reply = crate::windows::autostart::get(&state.store)?;
        reply.hotkey_errors = state.hotkeys.errors();
        Ok(reply)
    })
    .await
    .map_err(|_| Error::new("SETTINGS_IO", "读取桌面偏好设置任务中断"))?
}

#[tauri::command]
async fn desktop_settings_set(
    app: tauri::AppHandle,
    state: tauri::State<'_, Host>,
    patch: crate::preferences::Patch,
) -> Result<crate::preferences::SettingsReply> {
    state.ensure_not_app_restarting()?;
    let days = patch.log_retention_days;
    let hotkeys_changed = patch.hotkeys.is_some();
    let a = app.clone();
    let reply = tokio::task::spawn_blocking(move || -> Result<crate::preferences::SettingsReply> {
        let st = a.state::<Host>();
        let _lock = st.settings_lock.lock().unwrap();
        let result = crate::windows::autostart::set(&st.store, patch);
        st.record(crate::safe_log::HostEvent::Settings, &result);
        let mut reply = result?;
        *st.settings.lock().unwrap() = reply.preferences.clone();
        // The store has committed. Publish the retention order under the same
        // writer lock; a full trim queue cannot turn a committed patch into a
        // failed save. The archive checks its atomic limit on every batch and
        // the existing service monitor retries per (service PID, days).
        if let Some(days) = days {
            let trim = crate::safe_archive::retention(days);
            if trim.is_err() { st.record(crate::safe_log::HostEvent::Diagnostics, &trim); }
        }
        if !reply.preferences.remember_window {
            let mut mem = st.window_memory.lock().unwrap();
            mem.debounce.cancel();
            mem.pending_disk = None;
        }
        reply.hotkey_errors = if hotkeys_changed {
            st.hotkeys.apply(&reply.preferences.hotkeys)
        } else {
            st.hotkeys.errors()
        };
        Ok(reply)
    })
    .await
    .map_err(|_| Error::new("SETTINGS_IO", "保存桌面偏好设置任务中断"))??;
    if days.is_some() {
        let sync = state.network.sync_retention().await;
        if sync.is_err() { state.record(crate::safe_log::HostEvent::Diagnostics, &sync); }
    }
    Ok(reply)
}

#[tauri::command(rename_all = "snake_case")]
fn tray_sync(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Host>,
    snapshot: Option<crate::tray_controls::Snapshot>,
    listener_ready: Option<bool>,
    delivery_ack: Option<String>,
) -> Result<()> {
    if window.label() != "main" {
        return Err(Error::new("CALLER_DENIED", "仅主窗口可同步托盘状态"));
    }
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
    if let Some(mut snapshot) = snapshot {
        // A delayed WebView response cannot undo a native fallback.
        if let Some(enabled) = state.network.proxy_snapshot() {
            snapshot.system_proxy = enabled;
        }
        current.sync_with_tun(snapshot, state.network.tun_snapshot().tray_status());
    }
    drop(current);
    if resend {
        let _ = window.emit("network-changed", ());
    }
    crate::tray_native::refresh_if_visible(window.app_handle());
    sync_main_window_visibility(window.app_handle(), resend);
    Ok(())
}

pub(super) fn tray_copy_proxy_native(
    app: &tauri::AppHandle,
    revision: &str,
    id: &str,
) -> Result<()> {
    let state = app.state::<Host>();
    let copy_cmd = {
        let mut current = state.tray_state.lock().unwrap();
        current.native_busy(state.tray_native_busy());
        current.select_copy_proxy(revision, id)?
    };
    if let Some(cmd) = copy_cmd {
        crate::tray_controls::set_clipboard_text(&cmd)?;
        return Ok(());
    }
    Err(Error::new("ACTION_DENIED", "该托盘菜单项不是复制代理命令项"))
}

pub(super) fn tray_select_native(app: &tauri::AppHandle, revision: String, id: String) {
    let state = app.state::<Host>();
    let result: Result<()> = (|| {
        if id.len() > 128 || revision.len() > 20 {
            return Err(Error::new("INVALID_PARAMS", "托盘菜单选项标识无效"));
        }
        if id == "show" {
            show_main(app);
            return Ok(());
        }
        if id == "quit" {
            request_quit(app.clone());
            return Ok(());
        }
        if state.tray_native_busy() {
            return Err(Error::new("CORE_BUSY", "生命周期操作尚未完成，请查看主窗口"));
        }
        let has_main = app.get_webview_window("main").is_some();
        if !has_main {
            let headless_action = {
                let mut current = state.tray_state.lock().unwrap();
                current.native_busy(state.tray_native_busy());
                current.select_headless(&revision, &id)?
            };
            if let Some((token, action)) = headless_action {
                crate::tray_native::refresh_if_visible(app);
                let a = app.clone();
                tauri::async_runtime::spawn(async move {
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
                    if app.emit_to("main", "tray-action", delivery).is_err() {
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

fn spawn_delivery_timeout(app: tauri::AppHandle, delivery_id: String) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let expired = {
            let state = app.state::<Host>();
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
    app: tauri::AppHandle,
    token: String,
}

impl Drop for HeadlessTrayGuard {
    fn drop(&mut self) {
        let state = self.app.state::<Host>();
        state.tray_state.lock().unwrap().finish_headless(&self.token);
        crate::tray_native::refresh_if_visible(&self.app);
    }
}

fn handle_hotkey_action(app: tauri::AppHandle, action: crate::hotkeys::HotkeyAction) {
    use crate::hotkeys::HotkeyAction;
    if action == HotkeyAction::ToggleWindow {
        let a = app.clone();
        let _ = app.run_on_main_thread(move || {
            let is_shown = a.get_webview_window("main").is_some_and(|w| {
                w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false)
            });
            if is_shown {
                hide_main_to_tray(&a);
            } else {
                show_main(&a);
            }
        });
        return;
    }

    tauri::async_runtime::spawn(async move {
        let state = app.state::<Host>();
        if state.tray_native_busy() || state.lifecycle.quitting.load(Ordering::SeqCst) {
            return;
        }

        let main_ready = app.get_webview_window("main").is_some()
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
                HotkeyAction::ToggleTun => match state.network.status().await.and_then(|s| s.tun.tun_toggle_target()) {
                    Ok(enabled) => crate::tray_controls::Action::Tun { enabled },
                    Err(e) => {
                        tray_feedback(&app, e);
                        return;
                    }
                },
            };

            let delivered = if app.get_webview_window("main").is_some() {
                let mut current = state.tray_state.lock().unwrap();
                if current.listener_ready {
                    match current.deliver_action(tray_action.clone()) {
                        Ok(delivery) => {
                            if app.emit_to("main", "tray-action", &delivery).is_ok() {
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
                return;
            }
        }

        // Headless path: serialize via begin_headless() + state.control.lock().await before
        // reading live network status so rapid double-presses never read stale state or jitter.
        let Some(token) = state.tray_state.lock().unwrap().begin_headless() else {
            return;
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
                execute_toggle_proxy_headless(&app, &state).await;
            }
            HotkeyAction::ToggleTun => {
                execute_toggle_tun_headless(&app, &state).await;
            }
        }
    });
}

pub(super) fn tray_feedback(app: &tauri::AppHandle, error: Error) {
    let state = app.state::<Host>();
    state.record::<()>(crate::safe_log::HostEvent::Tray, &Err(error.clone()));
    let ready = state.tray_state.lock().unwrap().listener_ready;
    let _ = app.emit_to("main", "tray-menu-error", error.clone());
    show_main(app);
    if !ready {
        crate::windows::installed_handoff::message(&error.message);
    }
}


async fn select_file(
    app: tauri::AppHandle,
    kind: crate::windows::dialogs::Kind,
) -> Result<Option<std::path::PathBuf>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let a = app.clone();
    app.run_on_main_thread(move || {
        let owner = a
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0)
            .unwrap_or(std::ptr::null_mut());
        let _ = tx.send(crate::windows::dialogs::select(owner, kind));
    })
    .map_err(|_| Error::new("FILE_DIALOG", "无法打开系统文件选择对话框"))?;
    rx.await
        .map_err(|_| Error::new("FILE_DIALOG", "系统文件选择对话框操作中断"))?
}

#[tauri::command]
async fn document_import(
    app: tauri::AppHandle,
) -> Result<Option<crate::document_files::ImportedDocument>> {
    let path = select_file(app.clone(), crate::windows::dialogs::Kind::Import).await?;
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let result = crate::windows::dialogs::import(path);
        a.state::<Host>()
            .record(crate::safe_log::HostEvent::Import, &result);
        result
    })
    .await
    .map_err(|_| Error::new("FILE_DIALOG", "导入配置文件任务中断"))?
}

#[tauri::command]
async fn document_export(
    app: tauri::AppHandle,
    state: tauri::State<'_, Host>,
) -> Result<crate::document_files::Saved> {
    let saved = {
        let _guard = state.control.lock().await;
        let core = state.core.as_ref().ok_or_else(|| state.core_error.clone())?;
        let reply = core
            .request("document.get", Value::Null, Duration::from_secs(5))
            .await?;
        crate::document::AcceptedDocument::from_reply(&reply)?
    };
    let path = select_file(
        app.clone(),
        crate::windows::dialogs::Kind::ConfigExport(saved.format),
    )
    .await?;
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let result = crate::windows::dialogs::save_document(path, &saved);
        a.state::<Host>()
            .record(crate::safe_log::HostEvent::Export, &result);
        result
    })
    .await
    .map_err(|_| Error::new("FILE_DIALOG", "导出配置文件任务中断"))?
}

#[tauri::command]
async fn workspace_open(app: tauri::AppHandle) -> Result<crate::document_files::Opened> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<Host>();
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
    reply.firewall = Some(crate::windows::firewall::snapshot().await);
    reply
}

#[tauri::command]
async fn diagnostics_get(
    state: tauri::State<'_, Host>,
) -> Result<crate::diagnostics::DiagnosticReply> {
    Ok(diagnostic(&state).await)
}

#[tauri::command]
async fn diagnostics_export(
    app: tauri::AppHandle,
    state: tauri::State<'_, Host>,
) -> Result<crate::document_files::Saved> {
    let path = select_file(app.clone(), crate::windows::dialogs::Kind::DiagnosticExport).await?;
    if path.is_none() {
        return Ok(crate::document_files::Saved { saved: false });
    }
    let mut reply = diagnostic(&state).await;
    reply.bound_export();
    // bound_export measures compact bytes. Preserve all retained evidence if
    // indentation alone would push the file above the dialog's 1 MiB cap.
    let bytes = serde_json::to_vec_pretty(&reply)
        .and_then(|pretty| {
            if pretty.len() > 1024 * 1024 {
                serde_json::to_vec(&reply)
            } else {
                Ok(pretty)
            }
        })
        .map_err(|_| Error::new("DIAGNOSTIC_FIELD_REJECTED", "无法序列化安全诊断报告"))?;
    let a = app.clone();
    tokio::task::spawn_blocking(move || {
        let result = crate::windows::dialogs::save(path, &bytes, 1024 * 1024);
        a.state::<Host>()
            .record(crate::safe_log::HostEvent::Diagnostics, &result);
        result
    })
    .await
    .map_err(|_| Error::new("FILE_DIALOG", "导出诊断报告任务中断"))?
}

pub(super) fn prepare_uac_window(app: &tauri::AppHandle) {
    show_main(app);
    if let Some(w) = app.get_webview_window("main") {
        crate::windows::identity::set_uac_owner(w.hwnd().map(|h| h.0 as isize).unwrap_or(0));
    }
}

/// UI-thread-only in-memory capture: queries HWND placement without performing any disk I/O.
fn capture_window_slot_on_ui_thread(app: &tauri::AppHandle, cancel_debounce: bool) -> bool {
    let state = app.state::<Host>();
    let mut memory = state.window_memory.lock().unwrap();
    if cancel_debounce {
        memory.debounce.cancel();
    }
    if !state.settings.lock().unwrap().remember_window {
        return false;
    }
    let captured = (|| -> Result<Option<crate::window_geometry::WindowState>> {
        let w = app
            .get_webview_window("main")
            .ok_or_else(|| Error::new("WINDOW_MISSING", "主窗口当前不可用"))?;
        let hwnd = w
            .hwnd()
            .map_err(|_| Error::new("WINDOW_FAILED", "无法查询主窗口句柄"))?
            .0;
        crate::windows::window_state::capture(hwnd)
    })();
    match captured {
        Ok(Some(saved)) => {
            let force_max = state.pending_maximize.load(Ordering::SeqCst);
            memory.stage_capture(saved, force_max)
        }
        Ok(None) => false,
        Err(e) => {
            drop(memory);
            state.record::<()>(crate::safe_log::HostEvent::Settings, &Err(e));
            false
        }
    }
}

fn flush_pending_window_slot(app: &tauri::AppHandle) {
    let state = app.state::<Host>();
    let pending = state.window_memory.lock().unwrap().take_pending_disk();
    if let Some(saved) = pending {
        let res = crate::window_geometry::save(&state.store, &saved);
        if res.is_err() {
            state.record(crate::safe_log::HostEvent::Settings, &res);
        }
    }
}

/// Captures coordinates on the UI thread into memory slot and flushes asynchronously on a blocking worker.
fn save_window_now(app: &tauri::AppHandle) {
    if capture_window_slot_on_ui_thread(app, true) {
        let a = app.clone();
        tauri::async_runtime::spawn_blocking(move || flush_pending_window_slot(&a));
    }
}

/// Safe cross-thread window persistence for background/update tasks: hops to UI thread to read HWND,
/// then writes to disk via `spawn_blocking`.
pub(super) async fn save_window_async(app: &tauri::AppHandle) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let a = app.clone();
    if app
        .run_on_main_thread(move || {
            let staged = capture_window_slot_on_ui_thread(&a, true);
            let _ = tx.send(staged);
        })
        .is_ok()
    {
        if rx.await.unwrap_or(false) {
            let a2 = app.clone();
            let _ = tokio::task::spawn_blocking(move || flush_pending_window_slot(&a2)).await;
        }
    }
}

fn set_webview_memory_low(w: &tauri::WebviewWindow, low: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;
    let level = if low {
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
    } else {
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
    };
    let _ = w.with_webview(move |wv| unsafe {
        if let Ok(core) = wv.controller().CoreWebView2() {
            if let Ok(core19) = core.cast::<ICoreWebView2_19>() {
                let _ = core19.SetMemoryUsageTargetLevel(level);
            }
        }
    });
}

fn sync_main_window_visibility(app: &tauri::AppHandle, force: bool) {
    let Some(w) = app.get_webview_window("main") else {
        return;
    };
    let hidden = crate::acrylic::main_window_hidden(w.is_visible().ok(), w.is_minimized().ok());
    let changed = {
        let state = app.state::<Host>();
        let mut last = state.main_hidden.lock().unwrap();
        if force {
            *last = None;
        }
        crate::acrylic::take_hidden_change(&mut last, hidden)
    };
    if let Some(hidden) = changed {
        set_webview_memory_low(&w, hidden);
        crate::acrylic::sync_visibility(&w, hidden);
        let _ = app.emit_to("main", crate::acrylic::MAIN_WINDOW_HIDDEN_EVENT, hidden);
    }
}

fn present_main_window_on_ui_thread(app: &tauri::AppHandle) {
    let Some(w) = app.get_webview_window("main") else {
        return;
    };
    let state = app.state::<Host>();
    if state.tray_hidden.load(Ordering::SeqCst) { return; }
    set_webview_memory_low(&w, false);
    if w.is_minimized().unwrap_or(false) {
        let _ = w.unminimize();
    }
    if state.pending_maximize.swap(false, Ordering::SeqCst) {
        let _ = w.maximize();
    }
    let _ = w.show();
    let _ = w.set_focus();
    sync_main_window_visibility(app, true);
}

// Called on the UI thread. Both orders are possible: document commit before
// native geometry restoration, or after it. Neither alone may show the window.
fn finish_first_show(app: &tauri::AppHandle) {
    let state = app.state::<Host>();
    if state.creating_main.load(Ordering::SeqCst) || !state.pending_reveal.load(Ordering::SeqCst)
        || state.tray_hidden.load(Ordering::SeqCst) { return; }
    let Some(surface) = state.first_surface.lock().unwrap().take() else { return; };
    if let FirstSurface::Solid(dark) = surface {
        let Some(w) = app.get_webview_window("main") else { return; };
        if crate::acrylic::solid_first(&w, dark).is_err() { return; }
    }
    state.pending_reveal.store(false, Ordering::SeqCst);
    state.retry_first_load.store(false, Ordering::SeqCst);
    present_main_window_on_ui_thread(app);
}

// A broken bundle must remain recoverable. The watchdog never shows the empty
// WebView; another explicit tray click retries navigation instead.
fn watch_first_load(app: &tauri::AppHandle) {
    let a = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let st = a.state::<Host>();
        if st.pending_reveal.load(Ordering::SeqCst) && !st.tray_hidden.load(Ordering::SeqCst)
            && !st.lifecycle.quitting.load(Ordering::SeqCst) {
            st.retry_first_load.store(true, Ordering::SeqCst);
            crate::windows::installed_handoff::message("Kat 主界面尚未就绪。若仍未打开，可再点托盘图标重新加载界面。代理连接不受影响。");
        }
    });
}

fn queue_window_save(app: &tauri::AppHandle) {
    sync_main_window_visibility(app, false);
    let state = app.state::<Host>();
    if !state.settings.lock().unwrap().remember_window {
        return;
    }
    if !state
        .window_memory
        .lock()
        .unwrap()
        .debounce
        .changed(std::time::Instant::now())
    {
        return;
    }
    let a = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut delay = Duration::from_millis(500);
        loop {
            tokio::time::sleep(delay).await;
            let tick = a
                .state::<Host>()
                .window_memory
                .lock()
                .unwrap()
                .debounce
                .poll(std::time::Instant::now());
            match tick {
                crate::window_geometry::Poll::Idle => break,
                crate::window_geometry::Poll::Wait(d) => delay = d,
                crate::window_geometry::Poll::Save => {
                    save_window_async(&a).await;
                    break;
                }
            }
        }
    });
}

fn build_main_window(
    app: &tauri::AppHandle,
) -> std::result::Result<tauri::WebviewWindow, Box<dyn std::error::Error>> {
    let config = app
        .config()
        .app
        .windows
        .first()
        .ok_or("缺少主窗口配置")?;
    let window = tauri::WebviewWindowBuilder::from_config(app, config)?
        .on_page_load(|w, payload| {
            if matches!(payload.event(), tauri::webview::PageLoadEvent::Started) {
                let s = w.state::<Host>();
                s.tray_state.lock().unwrap().listener_ready = false;
                *s.main_hidden.lock().unwrap() = None;
            }
        })
        .transparent(true)
        .on_navigation(|url| {
            url.scheme() == "tauri"
                || (url.scheme() == "http" && url.host_str() == Some("tauri.localhost"))
        })
        .icon(window_image())?
        .visible(false)
        .build()?;
    crate::windows::identity::set_uac_owner(window.hwnd().map(|h| h.0 as isize).unwrap_or(0));
    crate::acrylic::install(&window);
    let settings = app.state::<Host>().settings.lock().unwrap().clone();
    if settings.remember_window {
        let result = crate::windows::window_state::restore(&window, &app.state::<Host>().store);
        match result {
            Ok((max, corrupt)) => {
                if let Some(e) = corrupt {
                    app.state::<Host>()
                        .record::<()>(crate::safe_log::HostEvent::Settings, &Err(e));
                }
                app.state::<Host>()
                    .pending_maximize
                    .store(max, Ordering::SeqCst);
            }
            Err(e) => {
                app.state::<Host>()
                    .record::<()>(crate::safe_log::HostEvent::Settings, &Err(e));
                let _ = crate::windows::window_state::apply_default(&window);
            }
        }
    } else if let Err(e) = crate::windows::window_state::apply_default(&window) {
        app.state::<Host>()
            .record::<()>(crate::safe_log::HostEvent::Settings, &Err(e));
    }
    window.on_window_event({
        let a = app.clone();
        move |e| match e {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                if !a.state::<Host>().lifecycle.admit_close_window() {
                    show_main(&a);
                    return;
                }
                save_window_now(&a);
                if a.state::<Host>().settings.lock().unwrap().close_action
                    == crate::preferences::CloseAction::Quit
                {
                    request_quit(a.clone());
                } else {
                    let _ = close_to_tray(&a);
                }
                sync_main_window_visibility(&a, false);
            }
            tauri::WindowEvent::Moved(_)
            | tauri::WindowEvent::Resized(_)
            | tauri::WindowEvent::ScaleFactorChanged { .. } => queue_window_save(&a),
            tauri::WindowEvent::Focused(_) => sync_main_window_visibility(&a, false),
            _ => {}
        }
    });
    Ok(window)
}

pub(super) fn show_main(app: &tauri::AppHandle) {
    crate::tray_native::hide(app);
    let state = app.state::<Host>();
    state.tray_hidden.store(false, Ordering::SeqCst);
    if app.get_webview_window("main").is_some() {
        if state.pending_reveal.load(Ordering::SeqCst) {
            if state.retry_first_load.swap(false, Ordering::SeqCst) {
                if let Some(w) = app.get_webview_window("main") { let _ = w.reload(); }
                watch_first_load(app);
            } else {
                let a = app.clone();
                let _ = app.run_on_main_thread(move || finish_first_show(&a));
            }
            return;
        }
        let a = app.clone();
        let _ = app.run_on_main_thread(move || present_main_window_on_ui_thread(&a));
        return;
    }
    if state
        .creating_main
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    state.pending_reveal.store(true, Ordering::SeqCst);
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let built_ok = build_main_window(&a).is_ok();
        let a2 = a.clone();
        let _ = a.run_on_main_thread(move || {
            let st = a2.state::<Host>();
            st.creating_main.store(false, Ordering::SeqCst);
            if built_ok {
                finish_first_show(&a2);
                watch_first_load(&a2);
            } else {
                st.pending_reveal.store(false, Ordering::SeqCst);
                st.record::<()>(
                    crate::safe_log::HostEvent::Tray,
                    &Err(Error::new("WINDOW_FAILED", "无法重新创建主窗口")),
                );
            }
        });
    });
}

fn tray_image() -> tauri::image::Image<'static> {
    tauri::image::Image::new(include_bytes!("../icons/icon-32.rgba"), 32, 32)
}
fn window_image() -> tauri::image::Image<'static> {
    tauri::image::Image::new(include_bytes!("../icons/icon-128.rgba"), 128, 128)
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

fn ensure_tray(app: &tauri::AppHandle) -> bool {
    let state = app.state::<Host>();
    let mut held = state.tray.lock().unwrap();
    if let Some(tray) = held.as_ref() {
        if tray.set_icon(Some(tray_image())).is_ok() {
            return true;
        }
        state.record::<()>(
            crate::safe_log::HostEvent::Tray,
            &Err(Error::new("TRAY_ICON_FAILED", "系统托盘图标不可用")),
        );
    }
    held.take();
    app.remove_tray_by_id("kat-main");
    let built = (|| -> tauri::Result<tauri::tray::TrayIcon> {
        TrayIconBuilder::with_id("kat-main")
            .tooltip("Kat")
            .icon(tray_image())
            .show_menu_on_left_click(false)
            .on_tray_icon_event(|tray, event| {
                if let tauri::tray::TrayIconEvent::Click {
                    button: tauri::tray::MouseButton::Right,
                    button_state: tauri::tray::MouseButtonState::Up,
                    rect,
                    position,
                    ..
                } = &event
                {
                    let app = tray.app_handle();
                    // A long operation can delay the monitor past the evidence TTL.
                    refresh_tun_tray(app, &app.state::<Host>());
                    crate::tray_native::show(app, *rect, *position);
                    return;
                }
                if let tauri::tray::TrayIconEvent::Click {
                    button: tauri::tray::MouseButton::Left,
                    button_state: tauri::tray::MouseButtonState::Up,
                    ..
                } = event
                {
                    let app = tray.app_handle();
                    let mode = app.state::<Host>().settings.lock().unwrap().tray_click;
                    let (vis, min) = if let Some(w) = app.get_webview_window("main") {
                        (
                            w.is_visible().unwrap_or(false),
                            w.is_minimized().unwrap_or(false),
                        )
                    } else {
                        (false, false)
                    };
                    match crate::preferences::tray_action(mode, true, vis, min) {
                        crate::preferences::TrayAction::Show => show_main(app),
                        crate::preferences::TrayAction::Hide => hide_main_to_tray(app),
                        crate::preferences::TrayAction::Ignore => {}
                    }
                }
            })
            .build(app)
    })()
    .map_err(|_| Error::new("TRAY_CREATE_FAILED", "无法创建系统通知区域图标"));
    let result = crate::tray_lifecycle::verified(built, |tray| {
        tray.set_icon(Some(tray_image()))
            .map_err(|_| Error::new("TRAY_ICON_FAILED", "无法刷新系统通知区域图标"))
    });
    state.record(crate::safe_log::HostEvent::Tray, &result);
    match result {
        Ok(tray) => {
            *held = Some(tray);
            true
        }
        Err(_) => {
            app.remove_tray_by_id("kat-main");
            false
        }
    }
}

async fn apply_proxy_set_locked(app: &tauri::AppHandle, state: &Host, enabled: bool, from_tray: bool) -> Result<NetworkStatus> {
    state.ensure_not_app_restarting()?;
    let id = state.events.lock().unwrap().begin("proxy.set");
    let started = std::time::Instant::now();
    let r: Result<NetworkStatus> = async {
        let result = if from_tray {
            state.network.tray_proxy_set(enabled).await
        } else {
            state.network.proxy_set(enabled).await
        };
        refresh_tun_tray(app, state);
        let status = result?;
        if enabled && status.system_proxy.enabled { state.explicit_core_started(); }
        let _intent = state.settings_lock.lock().unwrap();
        crate::preferences::set_intent(&state.store, Some(enabled), None).map_err(|_| {
            Error::new(
                "NETWORK_INTENT_PENDING",
                "网络状态已提交，但开启意图未能保存；请重试保存，当前网络未被撤销",
            )
        })?;
        Ok(status)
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

async fn apply_tun_set_locked(app: &tauri::AppHandle, state: &Host, enabled: bool) -> Result<()> {
    state.ensure_not_app_restarting()?;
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
        let result = state.network.tun_set(enabled).await;
        refresh_tun_tray(app, state);
        result?;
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

async fn execute_toggle_proxy_headless(app: &tauri::AppHandle, state: &Host) {
    let outcome = {
        let _control = state.control.lock().await;
        match state.network.status().await {
            Ok(status) => apply_proxy_set_locked(app, state, !status.system_proxy.enabled, false).await,
            Err(e) => Err(e),
        }
    };
    match outcome {
        Ok(_) => {
            let _ = app.emit("network-changed", ());
        }
        Err(e) => tray_feedback(app, e),
    }
}

async fn execute_toggle_tun_headless(app: &tauri::AppHandle, state: &Host) {
    let outcome: Result<()> = {
        let _control = state.control.lock().await;
        match state.network.status().await.and_then(|s| s.tun.tun_toggle_target()) {
            Ok(target) => {
                apply_tun_set_locked(app, state, target)
                    .await
            }
            Err(e) => Err(e),
        }
    };
    match outcome {
        Ok(()) => {
            let _ = app.emit("network-changed", ());
        }
        Err(e) => tray_feedback(app, e),
    }
}

async fn execute_tray_action_headless(app: tauri::AppHandle, action: crate::tray_controls::Action) {
    use crate::tray_controls::Action;
    let state = app.state::<Host>();
    let result: Result<()> = match &action {
        Action::SystemProxy { enabled } => {
            let _control = state.control.lock().await;
            apply_proxy_set_locked(&app, &state, *enabled, true).await.map(|_| ())
        }
        Action::Tun { enabled } => {
            let _control = state.control.lock().await;
            apply_tun_set_locked(&app, &state, *enabled).await
        }
        Action::RestartCore => restart_kernel(&app, &state).await,
        // A window created since headless dispatch must check its own session.
        Action::RestartApp if app.get_webview_window("main").is_some() => {
            Err(Error::new("CORE_BUSY", "主窗口已打开，请重新选择重启应用"))
        }
        Action::RestartApp => restart_app(app.clone()),
        Action::CopyProxyEnv { shell } => {
            let (http_port, socks_port) = {
                let ts = state.tray_state.lock().unwrap();
                (ts.snapshot.http_port, ts.snapshot.socks_port)
            };
            crate::tray_controls::format_proxy_env(shell, http_port, socks_port)
                .ok_or_else(|| Error::new("INVALID_PARAMS", "代理端口未确认或不支持的终端类型"))
                .and_then(|cmd| crate::tray_controls::set_clipboard_text(&cmd))
        }
        Action::Quit => {
            request_quit(app.clone());
            Ok(())
        }
        Action::Mode { mode } => apply_headless_document_change(&app, &state, |doc| {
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
        } => apply_headless_document_change(&app, &state, |doc| {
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
            // Both switches use the controller's latest observation, not the requested value.
            if !matches!(action, Action::Tun { .. } | Action::SystemProxy { .. }) {
                state.tray_state.lock().unwrap().apply_headless_result(&action);
            }
            let _ = app.emit("network-changed", ());
        }
        Err(e) => {
            tray_feedback(&app, e);
        }
    }
}

async fn apply_headless_document_change(
    app: &tauri::AppHandle,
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

fn minimize_reachable(app: &tauri::AppHandle) {
    if app.get_webview_window("main").is_none() {
        let _ = build_main_window(app);
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show().and_then(|_| w.minimize());
        sync_main_window_visibility(app, false);
    }
}

fn hide_main_window_to_tray(app: &tauri::AppHandle, w: &tauri::WebviewWindow) -> tauri::Result<()> {
    let state = app.state::<Host>();
    w.hide()?;
    state.tray_hidden.store(true, Ordering::SeqCst);
    crate::tray_native::hide(app);
    Ok(())
}

fn hide_main_to_tray(app: &tauri::AppHandle) {
    save_window_now(app);
    let _ = close_to_tray(app);
    sync_main_window_visibility(app, false);
}

fn close_to_tray(app: &tauri::AppHandle) -> tauri::Result<()> {
    let w = app
        .get_webview_window("main")
        .ok_or(tauri::Error::WindowNotFound)?;
    crate::tray_lifecycle::hide_or_minimize(
        ensure_tray(app),
        || hide_main_window_to_tray(app, &w),
        || w.show().and_then(|_| w.minimize()),
    )
}

// Fixed installed-current-image relaunch only. Never force-kill core or release
// the singleton lock if `control.lock()` times out or `prepare_app_restart` fails!
fn restart_app(app: tauri::AppHandle) -> Result<()> {
    let state = app.state::<Host>();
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
        crate::windows::identity::require_normal_user()?;
        let root = crate::windows::security::require_installed()?;
        let mut env = app.env();
        let exe = tauri::process::current_binary(&env)
            .map_err(|_| Error::new("HOST_PATH", "无法确认当前应用路径，已取消重启"))?;
        if !exe.is_file() || !crate::windows::security::same_path(&exe, &root.join("kat-desktop.exe"))
        {
            return Err(Error::new(
                "INSTALL_RELAUNCH",
                "当前程序不是已安装的 Kat 主程序，已取消重启",
            ));
        }
        env.args_os.truncate(1);
        Ok(env)
    })();
    let env = match admitted {
        Ok(env) => env,
        Err(e) => {
            state.lifecycle.app_restarting.store(false, Ordering::SeqCst);
            show_main(&app);
            return Err(e);
        }
    };
    save_window_now(&app);
    let _ = app.emit("app-restarting", true);
    tauri::async_runtime::spawn(async move {
        let state = app.state::<Host>();
        let result = async {
            let _control = tokio::time::timeout(Duration::from_secs(3), state.control.lock())
                .await
                .map_err(|_| {
                    Error::new(
                        "CORE_BUSY",
                        "原生网络操作尚未完成，已取消应用重启并保留当前会话",
                    )
                })?;
            crate::lifecycle::prepare_app_restart(state.network.as_ref()).await?;
            flush_pending_window_slot(&app);
            let a = app.clone();
            app.run_on_main_thread(move || {
                let state = a.state::<Host>();
                state.lifecycle.quitting.store(true, Ordering::SeqCst);
                state.update_listener_stop.store(true, Ordering::SeqCst);
                state.hotkeys.shutdown();
                crate::tray_native::destroy(&a);
                let mut instance = state._instance.lock().unwrap();
                crate::safe_archive::flush();
                a.cleanup_before_exit();
                drop(instance.take());
                tauri::process::restart(&env);
            })
            .map_err(|_| {
                Error::new(
                    "WINDOW_FAILED",
                    "无法安排应用重启，窗口已保留；请检查网络和内核状态后重试",
                )
            })?;
            Ok(())
        }
        .await;
        state.record(crate::safe_log::HostEvent::Core, &result);
        if let Err(e) = result {
            state.lifecycle.app_restarting.store(false, Ordering::SeqCst);
            let _ = app.emit("app-restarting", false);
            let _ = app.emit("app-restart-failed", e);
            let _ = app.emit("network-changed", ());
            show_main(&app);
        }
    });
    Ok(())
}

enum QuitCheck {
    Idle,
    Waiting(String),
    Emergency,
}

#[derive(serde::Deserialize)]
struct QuitReply {
    request: String,
    approved: bool,
}

// Normal user exits ask the live document session. Do not acquire control,
// change lifecycle flags, or hold a Rust lock while waiting for the WebView.
fn request_quit(app: tauri::AppHandle) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let state = app.state::<Host>();
    if state.lifecycle.quitting.load(Ordering::SeqCst) { return; }
    if app.get_webview_window("main").is_none() {
        quit(app);
        return;
    }
    let request = NEXT.fetch_add(1, Ordering::Relaxed).to_string();
    {
        let mut check = state.quit_check.lock().unwrap();
        if !matches!(*check, QuitCheck::Idle) { return; }
        *check = QuitCheck::Waiting(request.clone());
    }
    let sent = app.emit_to("main", "quit-requested", &request).is_ok();
    tauri::async_runtime::spawn(async move {
        if sent { tokio::time::sleep(Duration::from_secs(3)).await; }
        let state = app.state::<Host>();
        {
            let mut check = state.quit_check.lock().unwrap();
            if !matches!(&*check, QuitCheck::Waiting(id) if id == &request) { return; }
            // Invalidate late replies before offering independent native recovery.
            *check = QuitCheck::Emergency;
        }
        let confirmed = !state.lifecycle.quitting.load(Ordering::SeqCst)
            && tauri::async_runtime::spawn_blocking(confirm_emergency_quit).await.unwrap_or(false);
        *state.quit_check.lock().unwrap() = QuitCheck::Idle;
        if confirmed { quit(app); }
    });
}

fn confirm_emergency_quit() -> bool {
    use crate::windows::identity::wide;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    let message = wide("主窗口未响应，无法检查配置草稿。仍要恢复网络并退出 Kat 吗？\n未保存的更改将丢失。选择“否”可取消退出。");
    unsafe {
        MessageBoxW(std::ptr::null_mut(), message.as_ptr(), wide("退出 Kat").as_ptr(),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND) == IDYES
    }
}

// Native teardown remains independent of renderer responsiveness, including
// RunEvent::ExitRequested and the explicitly confirmed emergency path.
fn quit(app: tauri::AppHandle) {
    let state = app.state::<Host>();
    match state.lifecycle.begin_quit() {
        QuitAdmission::ShowMainBlocked => {
            let _ = app.emit_to("main", "quit-cancelled", ());
            show_main(&app);
            return;
        }
        QuitAdmission::AlreadyQuitting => return,
        QuitAdmission::Admitted => {}
    }
    // Emergency admission may run on a worker. Queue geometry capture on the
    // UI thread without making network restoration wait for a window reply.
    let save = app.clone();
    let _ = app.run_on_main_thread(move || save_window_now(&save));
    tauri::async_runtime::spawn(async move {
        let state = app.state::<Host>();
        let _control = state.control.lock().await;
        if state.lifecycle.app_restarting.load(Ordering::SeqCst) {
            state.lifecycle.quitting.store(false, Ordering::SeqCst);
            let _ = app.emit_to("main", "quit-cancelled", ());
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
            let _ = app.emit_to("main", "quit-cancelled", ());
            let _ = app.emit(
                "network-recovery-required",
                crate::tun_diagnostics::safe_event(&e),
            );
            show_main(&app);
            return;
        }
        flush_pending_window_slot(&app);
        state.hotkeys.shutdown();
        crate::tray_native::destroy(&app);
        state.update_listener_stop.store(true, Ordering::SeqCst);
        crate::safe_archive::flush();
        app.exit(0);
    });
}

#[tauri::command]
fn window_action(app: tauri::AppHandle, action: String, quit_reply: Option<QuitReply>) -> Result<Option<crate::acrylic::Snapshot>> {
    let w = app
        .get_webview_window("main")
        .ok_or_else(|| Error::new("WINDOW_MISSING", "主窗口当前不可用"))?;
    let result = match action.as_str() {
        "backdrop-light" | "backdrop-dark" => {
            crate::acrylic::request(&w, action == "backdrop-dark")
                .map_err(|_| Error::new("WINDOW_FAILED", "无法刷新窗口背景材质"))?;
            app.state::<Host>()
                .tray_state
                .lock()
                .unwrap()
                .theme(if action == "backdrop-dark" {
                    "dark"
                } else {
                    "light"
                });
            crate::tray_native::refresh_if_visible(&app);
            return Ok(None);
        }
        "drag" => w.start_dragging(),
        "minimize" => w.minimize(),
        "maximize" => {
            if w.is_maximized().unwrap_or(false) {
                w.unmaximize()
            } else {
                w.maximize()
            }
        }
        "close" => {
            if !app.state::<Host>().lifecycle.admit_close_window() {
                show_main(&app);
                return Ok(None);
            }
            save_window_now(&app);
            if app.state::<Host>().settings.lock().unwrap().close_action
                == crate::preferences::CloseAction::Quit
            {
                request_quit(app.clone());
                return Ok(None);
            } else {
                close_to_tray(&app)
            }
        }
        "first-backdrop-light" | "first-backdrop-dark" => {
            let state = app.state::<Host>();
            if state.creating_main.load(Ordering::SeqCst) || !state.pending_reveal.load(Ordering::SeqCst) {
                return Ok(None);
            }
            return Ok(crate::acrylic::prepare_first(&w, action.ends_with("-dark")));
        }
        "ready" | "ready-solid-light" | "ready-solid-dark" => {
            let state = app.state::<Host>();
            if state.pending_reveal.load(Ordering::SeqCst) {
                *state.first_surface.lock().unwrap() = Some(if action == "ready" { FirstSurface::Verified }
                    else { FirstSurface::Solid(action.ends_with("-dark")) });
                finish_first_show(&app);
            }
            return Ok(None);
        }
        "show" => {
            show_main(&app);
            return Ok(None);
        }
        "quit" => {
            if let Some(reply) = quit_reply {
                {
                    let state = app.state::<Host>();
                    let mut check = state.quit_check.lock().unwrap();
                    if !matches!(&*check, QuitCheck::Waiting(id) if id == &reply.request) {
                        return Err(Error::new("CORE_BUSY", "退出请求已过期，请重新确认"));
                    }
                    *check = QuitCheck::Idle;
                }
                if reply.approved { quit(app); } else { show_main(&app); }
            } else {
                request_quit(app);
            }
            return Ok(None);
        }
        "restart-app" => return restart_app(app).map(|_| None),
        _ => return Err(Error::new("ACTION_DENIED", "不支持的窗口操作")),
    };
    sync_main_window_visibility(&app, false);
    result.map(|_| None).map_err(|_| Error::new("WINDOW_FAILED", "窗口操作执行失败"))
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
    let built = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            update_recover,
            update_state,
            update_check,
            update_download,
            update_install,
            update_cancel,
            update_settings,
            update_handoff_reply,
            update_dismiss,
            core_request,
            core_restart,
            network_status,
            system_proxy_set,
            tun_set,
            network_service_install,
            network_service_uninstall,
            window_action,
            desktop_settings_get,
            desktop_settings_set,
            tray_sync,
            document_import,
            document_export,
            workspace_open,
            diagnostics_get,
            diagnostics_export,
            lan_addresses
        ])
        .setup(move |app| {
            if let Err(e) = crate::windows::identity::require_normal_user() {
                if e.code == "GUI_ELEVATED" {
                    crate::windows::identity::leave_elevated_launch();
                }
                return Err(Box::<dyn std::error::Error>::from(e));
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
                Err(e) => return Err(e.into()),
            };
            // Capture repeated launches before checking cached downloads or
            // starting the kernel. Don't consume them until initial visibility
            // and first-frame ownership have been established below.
            let wake_event = crate::windows::identity::create_wake_event();
            let workspace = app.path().app_local_data_dir()?;
            let store = crate::user_store::Store::new(workspace.clone())?;
            let (updates, startup_confirmation) = software_updates::State::new(&store)?;
            app.manage(updates);
            let loaded = crate::preferences::load(&store);
            let settings_error = loaded.as_ref().err().cloned();
            let settings = loaded.unwrap_or_default();
            crate::safe_archive::init_user(&store, settings.log_retention_days);
            let intent = crate::preferences::intent(&store);
            let intent_error = intent.as_ref().err().cloned();
            let last = intent.unwrap_or_default();
            let (core, core_error) = tauri::async_runtime::block_on(async {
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
            let handle = app.handle().clone();
            let quit_handle = handle.clone();
            network.set_quit_notice(move |waiting| {
                let _ = quit_handle.emit("quit-cleanup-pending", waiting);
                if waiting {
                    show_main(&quit_handle);
                }
            });
            let monitor_handle = handle.clone();
            let phase_handle = handle.clone();
            tauri::async_runtime::spawn(network.clone().monitor(move |e| {
                let _ = monitor_handle.emit(
                    "network-recovery-required",
                    crate::tun_diagnostics::safe_event(&e),
                );
                let _ = monitor_handle.emit("network-changed", ());
            }, move |base_restored| {
                let Some(state) = phase_handle.try_state::<Host>() else { return; };
                refresh_tun_tray(&phase_handle, &state);
                if base_restored { let _ = phase_handle.emit("network-changed", ()); }
            }));
            if let Some(c) = core.clone() {
                let e = events.clone();
                tauri::async_runtime::spawn(async move {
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
            let hotkeys = crate::hotkeys::HotkeyManager::new({
                let hk_app = app.handle().clone();
                move |action| handle_hotkey_action(hk_app.clone(), action)
            });
            let _ = hotkeys.apply(&settings.hotkeys);
            app.manage(Host {
                tray_state: std::sync::Mutex::new(crate::tray_controls::MenuState::default()),
                tray: std::sync::Mutex::new(None),
                core,
                core_error,
                lifecycle: network.lifecycle.clone(),
                settings_lock: network.settings_lock.clone(),
                network,
                quit_check: std::sync::Mutex::new(QuitCheck::Idle),
                update_listener_stop: Arc::new(AtomicBool::new(false)),
                events,
                settings: std::sync::Mutex::new(settings.clone()),
                window_memory: std::sync::Mutex::new(crate::window_geometry::Persistence::default()),
                pending_maximize: AtomicBool::new(false),
                pending_reveal: AtomicBool::new(false),
                first_surface: std::sync::Mutex::new(None),
                retry_first_load: AtomicBool::new(false),
                control: tokio::sync::Mutex::new(()),
                store,
                main_hidden: std::sync::Mutex::new(None),
                tray_hidden: AtomicBool::new(false),
                creating_main: AtomicBool::new(false),
                hotkeys,
                _instance: std::sync::Mutex::new(Some(instance)),
            });
            if let Some(c) = &app.state::<Host>().core {
                let c = c.clone();
                let mut life = c.life();
                tauri::async_runtime::spawn(async move {
                    loop {
                        if matches!(*life.borrow(), Life::Exited(_)) {
                            let state = handle.state::<Host>();
                            refresh_tun_tray(&handle, &state);
                            // Copy is host-direct even while control is busy. Recheck life
                            // inside the projection lock so a late exit cannot clear a new seed.
                            let changed = {
                                let mut tray = state.tray_state.lock().unwrap();
                                matches!(*life.borrow(), Life::Exited(_)) && tray.invalidate_hidden_ports()
                            };
                            if changed {
                                crate::tray_native::refresh_if_visible(&handle);
                            }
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
                                if recovered.is_ok() {
                                    confirm_hidden_ports(&handle, &state).await;
                                }
                                if let Some(e) = original {
                                    let _ = handle.emit(
                                        "network-recovery-required",
                                        crate::tun_diagnostics::safe_event(&e),
                                    );
                                }
                                if let Err(e) = recovered {
                                    state.record::<()>(
                                        crate::safe_log::HostEvent::Recovery,
                                        &Err(e.clone()),
                                    );
                                    let _ = handle.emit(
                                        "network-recovery-required",
                                        crate::tun_diagnostics::safe_event(&e),
                                    );
                                }
                                let _ = handle.emit("network-changed", ());
                            }
                        }
                        if life.changed().await.is_err() {
                            break;
                        }
                    }
                });
            }
            app.state::<Host>()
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
            crate::safe_log::component(
                "component.ready",
                crate::log_context::Component::Gui,
                "startup",
                crate::log_context::Phase::Complete,
                None,
                None,
            );
            let (window_ready_tx, window_ready_rx) = tokio::sync::oneshot::channel::<()>();
            let startup_settings_err = settings_error.clone();
            let startup_intent_err = intent_error.clone();
            let a = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let state = a.state::<Host>();
                let _control = state.control.lock().await;
                let result = if let Some(e) = startup_settings_err.or(startup_intent_err) {
                    Err(e)
                } else if let Some(c) = &state.core {
                    if let Err(e) = c.hello().await {
                        c.shutdown().await;
                        Err(e)
                    } else {
                        let migration = crate::windows::autostart::migrate_owned(&state.store);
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
                            match software_updates::keep_core_stopped(&state.store) {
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
                state.network.finish_startup_proxy();
                let need_tun = matches!(result, Ok(true));
                if need_tun {
                    // Publish under control so a later explicit OFF can cancel even
                    // while we are waiting for window readiness or install health.
                    software_updates::set_startup_tun_pending(&a, true);
                } else {
                    state.record(crate::safe_log::HostEvent::Startup, &result);
                }
                drop(_control);
                let _ = a.emit("network-changed", ());
                let _ = window_ready_rx.await;
                if let Err(e) = &result {
                    let _ = a.emit(
                        "network-recovery-required",
                        crate::tun_diagnostics::safe_event(e),
                    );
                    show_main(&a);
                }
                let _ = a.emit("network-changed", ());
                let _ = software_updates::confirm_install(a.clone(), startup_confirmation);
                // Hidden autostart has no WebView to publish the initial tray snapshot.
                if result.is_ok() && a.get_webview_window("main").is_none() {
                    let _control = state.control.lock().await;
                    confirm_hidden_ports(&a, &state).await;
                }
            });
            if installed_handoff {
                refresh_shell_icons();
            }
            let should_show = installed_handoff
                || crate::preferences::initially_visible(
                    &settings,
                    autostart_launch,
                    settings_error.is_some()
                        || intent_error.is_some()
                        || app.state::<Host>().core.is_none(),
                );
            if should_show {
                app.state::<Host>()
                    .pending_reveal
                    .store(true, Ordering::SeqCst);
                app.state::<Host>().creating_main.store(true, Ordering::SeqCst);
                let _window = build_main_window(app.handle())?;
                app.state::<Host>().creating_main.store(false, Ordering::SeqCst);
                finish_first_show(app.handle());
                watch_first_load(app.handle());
            } else {
                app.state::<Host>()
                    .tray_hidden
                    .store(true, Ordering::SeqCst);
            }
            if let Ok(wake_ev) = wake_event {
                let wake_app = app.handle().clone();
                std::thread::spawn(move || {
                    while crate::windows::identity::wait_wake_event(&wake_ev) {
                        show_main(&wake_app);
                    }
                });
            }
            let _ = window_ready_tx.send(());
            Ok(())
        })
        .build(tauri::generate_context!());
    let built = match built {
        Ok(a) => a,
        Err(_) => {
            crate::windows::installed_handoff::message(
                "Kat 窗口初始化失败，请从开始菜单或 Program Files 已安装目录以普通身份重新打开 Kat。",
            );
            return;
        }
    };
    built.run(|app, event| match event {
        tauri::RunEvent::Ready => {
            if !ensure_tray(app) {
                minimize_reachable(app);
            }
            crate::tray_native::prewarm(app);
            software_updates::start(app.clone());
        }
        tauri::RunEvent::ExitRequested { api, .. } => {
            let st = app.state::<Host>();
            if st.tray_hidden.load(Ordering::SeqCst)
                && !st.lifecycle.quitting.load(Ordering::SeqCst)
            {
                api.prevent_exit();
                return;
            }
            if !st.lifecycle.quitting.load(Ordering::SeqCst) {
                api.prevent_exit();
                quit(app.clone());
            }
        }
        _ => {}
    });
}
