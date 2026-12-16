//! One local, same-session channel to the WinUI process we actually launched.
//! No generic process, path, shell, URL, or internal core command is exposed.
use super::{App, Error, Result};
use crate::windows::{identity::{self, wide, Handle}, job, update_handoff};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{os::windows::io::AsRawHandle, process::Stdio, time::Duration,
    sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex}};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    process::{Child, Command},
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use windows_sys::Win32::{
    Foundation::{HWND, LocalFree},
    UI::WindowsAndMessaging::{AllowSetForegroundWindow, IsIconic, ShowWindowAsync, SW_MINIMIZE},
    Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES},
    System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeClientSessionId},
};

const LIMIT: usize = 32 * 1024 * 1024;
// First launch on a cold disk may need Windows to inspect the new signed
// payload and initialize the self-contained CLR before it can open the pipe.
// Keep identity, in-session handshake and all I/O deadlines unchanged.
const UI_COLD_START: Duration = Duration::from_secs(150);
const HANDSHAKE: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(20);

fn create(name: &str, sid: &str) -> Result<NamedPipeServer> {
    let acl = wide(&format!("D:P(A;;GRGW;;;{sid})S:(ML;;NW;;;ME)"));
    unsafe {
        let mut sd = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.as_ptr(), 1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(Error::new("PIPE_ACL", "无法创建用户专用管道权限"));
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let result = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .create_with_security_attributes_raw(format!(r"\\.\pipe\{name}"), (&mut attrs as *mut SECURITY_ATTRIBUTES).cast());
        LocalFree(sd);
        result.map_err(|e| Error::io("PIPE_CREATE", &e))
    }
}

struct Session {
    pipe: NamedPipeServer,
    child: Child,
    _job: Handle,
    pid: u32,
    stamp: u64,
}

impl Session {
    async fn connect() -> Result<Self> {
        let exe = tokio::task::spawn_blocking(crate::winui_bundle::executable).await
            .map_err(|_| Error::new("UI_SPAWN", "准备主窗口失败"))??;
        let me = identity::current()?;
        let name = format!("Kat-{}", &update_handoff::nonce()?[..32]);
        let pipe = create(&name, &me.sid)?;
        let mut child = Command::new(&exe)
            .env_clear().envs(crate::winui_bundle::environment()?)
            .current_dir(exe.parent().ok_or_else(|| Error::new("UI_SPAWN", "主窗口路径无效"))?)
            .arg("--pipe").arg(&name).arg("--host").arg(std::process::id().to_string())
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .kill_on_drop(true).spawn().map_err(|e| Error::io("UI_SPAWN", &e))?;
        let denied = || Error::new("UI_IDENTITY", "无法核对主窗口进程身份");
        let process = child.raw_handle().ok_or_else(denied)? as usize;
        let job = job::for_child(process as _, exe.as_os_str())?;
        let stamp = identity::process_stamp(process as _)?;
        tokio::select! {
            _ = child.wait() => return Err(disconnected()),
            r = timeout(UI_COLD_START, pipe.connect()) => {
                r.map_err(|_| Error::new("UI_CONNECT_TIMEOUT", "等待主窗口连接超时"))?
                    .map_err(|e| Error::io("PIPE_CONNECT", &e))?;
            }
        }
        let (mut pid, mut session) = (0, 0);
        let h = pipe.as_raw_handle() as _;
        if unsafe { GetNamedPipeClientProcessId(h, &mut pid) == 0 || GetNamedPipeClientSessionId(h, &mut session) == 0 }
            || session != me.session || pid == 0 || child.id() != Some(pid)
            || child.try_wait().map_err(|_| denied())?.is_some()
            || identity::process_identity(process as _)? != me
        {
            return Err(denied());
        }
        Ok(Self { pipe, child, _job: job, pid, stamp })
    }
}

fn disconnected() -> Error { Error::new("UI_DISCONNECTED", "主窗口连接已断开") }
fn invalid() -> Error { Error::new("INVALID_PARAMS", "无效的窗口通信参数") }

// Keep each command's permit through its reply write, not just dispatch.
pub(super) struct Output(Vec<u8>, Option<OwnedSemaphorePermit>);

struct Window { ready: bool, visible: bool }

pub(super) struct Bridge {
    output: mpsc::Sender<Output>,
    window: Mutex<Window>,
    initialized: AtomicBool,
    finished: AtomicBool,
    disconnected: AtomicBool,
}

impl Bridge {
    pub(super) fn new(visible: bool) -> (Self, mpsc::Receiver<Output>) {
        let (output, rx) = mpsc::channel(96);
        (Self {
            output, window: Mutex::new(Window { ready: false, visible }),
            initialized: AtomicBool::new(false),
            finished: AtomicBool::new(false), disconnected: AtomicBool::new(false),
        }, rx)
    }
    pub(super) fn ready(&self) -> bool {
        self.window.lock().unwrap().ready && !self.disconnected()
    }
    pub(super) fn initialized(&self) -> bool { self.initialized.load(Ordering::SeqCst) }
    pub(super) fn disconnected(&self) -> bool { self.disconnected.load(Ordering::SeqCst) }
    pub(super) fn finished(&self) -> bool { self.finished.load(Ordering::SeqCst) }
    pub(super) fn finish(&self) {
        self.finished.store(true, Ordering::SeqCst);
        // Process/pipe teardown is authoritative even if the client stopped reading.
        let _ = self.event("native-exit", ());
    }
    pub(super) fn owner(&self) -> Result<HWND> {
        identity::native_owner().map(|(hwnd, _)| hwnd).ok_or_else(disconnected)
    }
    pub(super) fn visibility(&self) -> (bool, bool) {
        let w = self.window.lock().unwrap();
        let minimized = self.owner().is_ok_and(|hwnd| unsafe { IsIconic(hwnd) != 0 });
        (w.visible, minimized)
    }
    pub(super) fn present(&self, visible: bool) -> Result<()> {
        let mut w = self.window.lock().unwrap();
        if w.ready {
            if visible {
                if let Some((_, pid)) = identity::native_owner() {
                    unsafe { AllowSetForegroundWindow(pid); }
                }
            }
            self.event(if visible { "native-show" } else { "native-hide" }, ())?;
        }
        w.visible = visible;
        Ok(())
    }
    pub(super) fn minimize(&self) -> Result<()> {
        if unsafe { ShowWindowAsync(self.owner()?, SW_MINIMIZE) } == 0 {
            return Err(Error::new("WINDOW_FAILED", "无法最小化主窗口"));
        }
        Ok(())
    }
    fn event<T: Serialize>(&self, event: &str, payload: T) -> Result<()> {
        #[derive(Serialize)]
        struct Event<'a, T> { event: &'a str, payload: T }
        let mut bytes = serde_json::to_vec(&Event { event, payload }).map_err(|_| invalid())?;
        if bytes.len() > LIMIT { return Err(invalid()); }
        bytes.push(b'\n');
        self.output.try_send(Output(bytes, None)).map_err(|_| disconnected())
    }
}

pub(super) trait NativeEvents {
    fn native_event<T: Serialize>(&self, event: &str, payload: T) -> Result<()>;
}
impl NativeEvents for App {
    fn native_event<T: Serialize>(&self, event: &str, payload: T) -> Result<()> {
        self.host().native.event(event, payload)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u64,
    command: String,
    args: Map<String, Value>,
}

impl Request {
    fn arg<T: serde::de::DeserializeOwned>(&mut self, key: &str) -> Result<T> {
        serde_json::from_value(self.args.remove(key).unwrap_or(Value::Null)).map_err(|_| invalid())
    }
}

type Input = BufReader<ReadHalf<NamedPipeServer>>;
async fn read(input: &mut Input) -> Result<Request> {
    // Idle waiting is unlimited. Once a frame begins, cap both bytes and time.
    if input.fill_buf().await.map_err(|_| disconnected())?.is_empty() { return Err(disconnected()); }
    let mut bytes = Vec::new();
    let mut limited = input.take((LIMIT + 1) as u64);
    timeout(IO_TIMEOUT, limited.read_until(b'\n', &mut bytes)).await
        .map_err(|_| invalid())?.map_err(|_| disconnected())?;
    if bytes.pop() != Some(b'\n') { return Err(invalid()); }
    let r: Request = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if r.id == 0 || r.command.is_empty() || r.command.len() > 64 { return Err(invalid()); }
    Ok(r)
}

fn reply(id: u64, result: Result<Value>) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Data { id: u64, ok: bool, data: Value }
    #[derive(Serialize)]
    struct Failure { id: u64, ok: bool, error: Error }
    let mut bytes = match result {
        Ok(data) => serde_json::to_vec(&Data { id, ok: true, data }),
        Err(error) => serde_json::to_vec(&Failure { id, ok: false, error }),
    }.map_err(|_| invalid())?;
    if bytes.len() > LIMIT {
        bytes = serde_json::to_vec(&Failure { id, ok: false,
            error: Error::new("PIPE_LIMIT", "返回数据超出主窗口通信上限") }).map_err(|_| invalid())?;
    }
    bytes.push(b'\n');
    Ok(bytes)
}

async fn write(output: &mut WriteHalf<NamedPipeServer>, bytes: &[u8]) -> Result<()> {
    timeout(IO_TIMEOUT, output.write_all(bytes)).await
        .map_err(|_| disconnected())?.map_err(|_| disconnected())
}

fn encode<T: Serialize>(v: T) -> Result<Value> {
    serde_json::to_value(v).map_err(|_| Error::new("PIPE_DATA", "宿主响应序列化失败"))
}

// Keep the native wire argument conventions, including tray_sync snake_case.
// Everything past this adapter is the same implementation as the desktop host.
async fn dispatch(app: App, mut r: Request) -> Result<Value> {
    let state = app.host();
    if state.native.disconnected() || state.native.finished() { return Err(disconnected()); }
    // A developer UI cannot opt into installer-only operations via the pipe.
    if !cfg!(feature = "winui-embedded") && matches!(r.command.as_str(),
        "update_install" | "update_recover" | "network_service_install" | "network_service_uninstall") {
        return Err(Error::new("INSTALL_USE_SETUP", "该操作需要签名安装版"));
    }
    match r.command.as_str() {
        "core_request" => super::core_request(state, r.arg("method")?, r.arg("params")?).await,
        "core_restart" => encode(super::core_restart(app.clone(), state).await?),
        "network_status" => encode(super::network_status(state).await?),
        "system_proxy_set" => encode(super::system_proxy_set(state, r.arg("enabled")?).await?),
        "tun_set" => encode(super::tun_set(app.clone(), state, r.arg("enabled")?).await?),
        "network_service_install" => encode(super::network_service_install(state).await?),
        "network_service_uninstall" => encode(super::network_service_uninstall(state).await?),
        "desktop_settings_get" => encode(super::desktop_settings_get(app).await?),
        "desktop_settings_set" => encode(super::desktop_settings_set(app.clone(), state, r.arg("patch")?).await?),
        "document_import" => encode(super::document_import(app).await?),
        "document_export" => encode(super::document_export(app.clone(), state).await?),
        "workspace_open" => encode(super::workspace_open(app).await?),
        "diagnostics_get" => encode(super::diagnostics_get(state).await?),
        "diagnostics_export" => encode(super::diagnostics_export(app.clone(), state).await?),
        "lan_addresses" => encode(super::lan_addresses().await?),
        "update_recover" => encode(super::update_recover(app).await?),
        "update_state" => encode(super::update_state(app)),
        "update_check" => encode(super::update_check(app)?),
        "update_download" => encode(super::update_download(app, r.arg("offer")?)?),
        "update_install" => {
            let offer = r.arg("offer")?;
            // Rehashing a full installer must not starve pipe and cleanup tasks.
            encode(tokio::task::spawn_blocking(move || super::update_install(app, offer))
                .await.map_err(|_| Error::new("UPDATE_LAUNCH", "更新校验任务中断"))??)
        }
        "update_cancel" => encode(super::update_cancel(app, r.arg("offer")?)?),
        "update_settings" => encode(super::update_settings(app, r.arg("autoCheck")?).await?),
        "update_handoff_reply" => encode(super::update_handoff_reply(app, r.arg("nonce")?, r.arg("accepted")?)?),
        "update_dismiss" => encode(super::update_dismiss(app)),
        "tray_sync" => encode(super::sync_tray(&app, state, r.arg("snapshot")?,
                                             r.arg("listener_ready")?, r.arg("delivery_ack")?)?),
        "native_visibility" => {
            state.native.window.lock().unwrap().visible = r.arg("visible")?;
            Ok(Value::Null)
        }
        "window_action" => {
            let action = r.arg("action")?;
            let (tx, rx) = oneshot::channel();
            let a = app.clone();
            app.post_ui(move || { let _ = tx.send(super::window_action(a, action)); })
                .map_err(|_| disconnected())?;
            encode(rx.await.map_err(|_| disconnected())??)
        }
        _ => Err(Error::new("COMMAND_DENIED", "未授权的宿主命令")),
    }
}

async fn handshake(app: &App, input: &mut Input, output: &mut WriteHalf<NamedPipeServer>,
                   pid: u32, stamp: u64) -> Result<()> {
    loop {
        let mut r = read(input).await?;
        let id = r.id;
        // A window may need the saved preferences before it can first activate.
        if r.command == "desktop_settings_get" {
            write(output, &reply(id, dispatch(app.clone(), r).await)?).await?;
            continue;
        }
        if r.command != "native_ready" {
            write(output, &reply(id, Err(Error::new("UI_NOT_READY", "请先注册主窗口")))?).await?;
            continue;
        }
        let hwnd = r.arg("hwnd")?;
        if let Err(e) = identity::bind_native_owner(pid, stamp, hwnd) {
            write(output, &reply(id, Err(e.clone()))?).await?;
            return Err(e);
        }
        let visible = {
            let state = app.host();
            let mut w = state.native.window.lock().unwrap();
            w.ready = true;
            w.visible
        };
        // Serialize this reply before draining any queued startup events.
        write(output, &reply(id, Ok(serde_json::json!({"visible": visible})))?).await?;
        return Ok(());
    }
}

async fn requests(app: &App, mut input: Input, ready: oneshot::Sender<()>) -> Result<()> {
    // native_ready authenticates the HWND before the shell has loaded its
    // preferences, created the visual tree and applied initial visibility.
    // A tray listener alone is not proof that the shell finished starting.
    let mut ready = Some(ready);
    let deadline = tokio::time::Instant::now() + HANDSHAKE;
    let normal = Arc::new(Semaphore::new(16));
    let urgent = Arc::new(Semaphore::new(4));
    let tx = app.host().native.output.clone();
    loop {
        let r = if ready.is_some() {
            tokio::time::timeout_at(deadline, read(&mut input)).await
                .map_err(|_| Error::new("UI_INIT_TIMEOUT", "主窗口未完成初始化"))??
        } else {
            read(&mut input).await?
        };
        let id = r.id;
        let priority = matches!(r.command.as_str(), "tray_sync" | "native_visibility" | "window_action" | "update_cancel" | "update_handoff_reply")
            || (r.command == "core_request" && r.args.get("method").and_then(Value::as_str) == Some("subscription.cancel"));
        let permit = match normal.clone().try_acquire_owned()
            .or_else(|e| if priority { urgent.clone().try_acquire_owned() } else { Err(e) }) {
            Ok(permit) => permit,
            Err(_) => {
                let busy = Error::new("CORE_BUSY", "并发操作过多，请稍后重试");
                tx.send(Output(reply(id, Err(busy))?, None)).await.map_err(|_| disconnected())?;
                continue;
            }
        };
        // UI state updates and delivery acknowledgments are short and ordered;
        // a previous snapshot must never overwrite a newer one through scheduling.
        if matches!(r.command.as_str(), "tray_sync" | "native_visibility") {
            let post_init = r.command == "native_visibility";
            let result = dispatch(app.clone(), r).await;
            let initialized = post_init && result.is_ok();
            let bytes = reply(id, result)?;
            tx.send(Output(bytes, Some(permit))).await.map_err(|_| disconnected())?;
            if initialized {
                if let Some(notify) = ready.take() {
                    app.host().native.initialized.store(true, Ordering::SeqCst);
                    let _ = notify.send(());
                }
            }
            continue;
        }
        let app = app.clone();
        let tx = tx.clone();
        // Do not abort a partially completed network mutation on EOF. Original
        // control/lifecycle locks serialize it with the subsequent cleanup.
        tokio::spawn(async move {
            let result = dispatch(app, r).await;
            if let Ok(bytes) = reply(id, result) {
                let _ = tx.send(Output(bytes, Some(permit))).await;
            }
        });
    }
}

async fn serve(app: &App, mut rx: mpsc::Receiver<Output>, ready: oneshot::Sender<()>) -> Result<()> {
    let Session { pipe, mut child, _job, pid, stamp } = Session::connect().await?;
    let (reader, mut writer) = tokio::io::split(pipe);
    let mut input = BufReader::new(reader);
    tokio::select! {
        _ = child.wait() => return Err(disconnected()),
        r = timeout(HANDSHAKE, handshake(app, &mut input, &mut writer, pid, stamp)) => {
            r.map_err(|_| Error::new("UI_TIMEOUT", "主窗口未能及时就绪"))??;
        }
    }
    let result = tokio::select! {
        _ = child.wait() => return Err(disconnected()),
        result = requests(app, input, ready) => result,
        result = async {
            while let Some(Output(bytes, permit)) = rx.recv().await {
                write(&mut writer, &bytes).await?;
                drop(permit);
            }
            Err(disconnected())
        } => result,
    };
    // End() disposes the pipe before it closes the window. On a committed
    // exit let the exact child finish saving placement before dropping its job.
    if app.host().native.finished() {
        let _ = timeout(Duration::from_secs(1), child.wait()).await;
    }
    result
}

pub(super) async fn run(app: App, rx: mpsc::Receiver<Output>, ready: oneshot::Sender<()>) {
    let result = serve(&app, rx, ready).await;
    let host = app.host();
    host.native.disconnected.store(true, Ordering::SeqCst);
    identity::clear_native_owner();
    host.tray_state.lock().unwrap().listener_ready = false;
    if host.native.finished() { return; }
    host.record(crate::safe_log::HostEvent::Recovery, &result);
    // Do not let a blocking error dialog prevent proxy/TUN rollback. If a
    // concurrent install or recovery holds the lifecycle gate, retain the same
    // instance and retry normal quit rather than force-killing the core.
    super::quit(app.clone());
    let code = result.err().unwrap_or_else(disconnected).code;
    if host.native.initialized() {
        tokio::task::spawn_blocking(move || {
            crate::windows::installed_handoff::message(&format!(
                "Kat 原生窗口意外断开（{code}），正在执行网络清理。请检查程序文件是否完整。"));
        });
    }
    while !host.native.finished() {
        tokio::time::sleep(Duration::from_secs(3)).await;
        if host.native.finished() { break; }
        // If the authenticated update handoff failed and its original recovery
        // is still pending, there is no UI left to request a safe retry.
        if super::software_updates::view_preparing(&app) {
            let _ = super::software_updates::recover(&app).await;
        }
        if !host.lifecycle.tray_native_busy() { super::quit(app.clone()); }
    }
}
