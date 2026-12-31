//! Main-window update coordinator. The WebView supplies only an action and an
//! already verified offer/nonce; it never supplies URLs or executable paths.
use super::{save_window_async, show_main, Host};
use crate::{
    error::{Error, Result},
    lifecycle::update_confirmation::{Gate, Reservation},
    update_check::{CheckOutcome, UpdateChecker, UpdateTransport, VerifiedOffer},
    update_manifest::UpdateKind,
    update_store::{resume, CachedCheck, Saved},
    user_store::Store,
};
use serde::Serialize;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::{Emitter, Manager};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn err(e: crate::update_manifest::UpdateError) -> Error {
    let mut out = Error::new(e.code, &e.message);
    out.retry_after = e.retry_after;
    out
}

// The digest identifies bytes, not an attempt. Retain each row's last receipt until
// the next explicit action on that row, even when discovery removes the offer.
#[derive(Clone, Serialize)]
pub struct Task {
    id: String,
    offer: String,
    step: &'static str,
    status: &'static str,
    message: String,
}

#[derive(Clone, Serialize)]
pub struct Row {
    pub kind: UpdateKind,
    pub task: Option<Task>,
    pub current: String,
    pub latest: Option<String>,
    pub phase: String,
    pub message: String,
    pub offer: Option<String>,
    pub received: u64,
    pub total: Option<u64>,
    pub downloaded: bool,
    pub notes: Option<String>,
    pub size_bytes: Option<u64>,
}
impl Row {
    fn new(kind: UpdateKind) -> Self {
        Self {
            kind,
            task: None,
            current: "—".into(),
            latest: None,
            phase: "idle".into(),
            message: "尚未检查".into(),
            offer: None,
            received: 0,
            total: None,
            downloaded: false,
            notes: None,
            size_bytes: None,
        }
    }

    fn start_task(&mut self, offer: &str, step: &'static str) -> String {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed).to_string();
        self.task = Some(Task {
            id: id.clone(), offer: offer.into(), step, status: "running", message: String::new(),
        });
        id
    }

    fn matches_task(&self, id: Option<&str>) -> bool {
        self.task.as_ref().map(|t| t.id.as_str()) == id
    }

    fn set_status(&mut self, status: &'static str) {
        if let Some(t) = &mut self.task {
            t.status = status;
            t.message = self.message.clone();
        }
    }

    fn busy(&self) -> bool {
        matches!(self.phase.as_str(), "downloading" | "cancelling" | "installing")
    }

    fn permits_install(&self, digest: &str, previous: Option<&str>, automatic: bool) -> bool {
        self.downloaded && self.offer.as_deref() == Some(digest) && self.matches_task(previous)
            && (!automatic || self.task.as_ref().is_some_and(|t| {
                t.step == "download" && t.offer == digest && t.status == "succeeded"
            }))
    }
}

struct Item {
    row: Row,
    offer: Option<VerifiedOffer>,
    transport: Option<UpdateTransport>,
    cancel: Arc<AtomicBool>,
}

#[derive(Clone, Serialize)]
pub struct Proposal {
    pub nonce: String,
    pub kind: String,
    pub version: String,
}
struct Pending {
    view: Proposal,
    answer: std::sync::mpsc::Sender<bool>,
}

#[derive(Clone, Default, Serialize)]
pub struct Confirmation {
    pub pending: bool,
    pub running: bool,
    pub message: String,
    #[serde(skip)]
    tun_prompt: bool,
}

pub struct State {
    confirmation: Mutex<Confirmation>,
    confirming: Gate,
    rolling_back: AtomicBool,
    checker: UpdateChecker,
    saved: Mutex<Saved>,
    persist_lock: Mutex<()>,
    items: Mutex<Vec<Item>>,
    pending: Mutex<Option<Pending>>,
    checking: AtomicBool,
    transport_wait: AtomicBool,
    notice: AtomicBool,
    preparing: AtomicBool,
    recovery_needed: AtomicBool,
    recovery_bridge: Mutex<Option<resume::Bridge>>,
    error: Mutex<String>,
}

#[derive(Serialize)]
pub struct View {
    pub confirmation: Confirmation,
    pub tun_only: bool,
    pub auto_check: bool,
    pub last_check: u64,
    pub checking: bool,
    pub rows: Vec<Row>,
    pub proposal: Option<Proposal>,
    pub notice: bool,
    pub preparing: bool,
    pub error: String,
}

// A new install must never enter protected recovery on behalf of a running GUI. The
// status file is published before replacement; read it independently of the UI toast.
fn pending_confirmation() -> Option<&'static str> {
    if matches!(crate::windows::install_location::read(), Ok(None)) {
        return None;
    }
    match crate::windows::update_install::pending_update() {
        Ok(None) => None,
        Ok(Some(p)) if p.phase == "awaiting_health" => Some("需要管理员确认才能完成上次更新"),
        _ => Some("上次更新尚未恢复，请正常退出 Kat 后使用完整安装程序恢复"),
    }
}

impl State {
    pub(super) fn new(store: &Store) -> Result<(Self, Reservation)> {
        let (saved, cached_rows) = Saved::load(store);
        let current = crate::windows::update_install::current_versions().ok();
        let items: Vec<Item> = [UpdateKind::Client, UpdateKind::Core]
            .into_iter()
            .map(|k| {
                let mut item = Item {
                    row: Row::new(k),
                    offer: None,
                    transport: None,
                    cancel: Arc::new(AtomicBool::new(false)),
                };
                if let (Some(cur), Some(cached)) = (current.as_ref(), cached_rows.iter().find(|c| c.kind == k)) {
                    let cur_ver = if k == UpdateKind::Client { &cur.app_version } else { &cur.core_version };
                    if cached.phase == "available" {
                        if let (Some(rid), Some(rtag), Some(mjson), Some(sighex)) = (
                            cached.release_id,
                            cached.release_tag.as_ref(),
                            cached.manifest_json.as_ref(),
                            cached.signature_hex.as_ref(),
                        ) {
                            let expected = crate::update_manifest::ExpectedRelease {
                                kind: k,
                                release_id: rid,
                                release_tag: rtag.clone(),
                            };
                            if let Ok(verified) = crate::update_manifest::verify(
                                mjson.as_bytes(),
                                sighex.as_bytes(),
                                &expected,
                                cur,
                            ) {
                                match verified.disposition() {
                                    crate::update_manifest::VersionDisposition::Newer => {
                                        let offer = VerifiedOffer::from_verified(verified, cached.notes.clone());
                                        let digest = offer.digest().to_owned();
                                        let asset_bytes = offer.manifest().asset.bytes;
                                        let asset_sha = offer.manifest().asset.sha256.clone();
                                        item.row.latest = Some(offer.manifest().version.clone());
                                        item.row.offer = Some(digest.clone());
                                        item.row.notes = cached.notes.clone();
                                        item.row.size_bytes = Some(asset_bytes);
                                        let already_downloaded = crate::windows::update_handoff::cache(&digest)
                                            .ok()
                                            .and_then(|c| pin_asset(&c.path().join("asset.exe"), asset_bytes, &asset_sha).ok())
                                            .is_some();
                                        if already_downloaded {
                                            item.row.phase = "downloaded".into();
                                            item.row.downloaded = true;
                                            item.row.received = asset_bytes;
                                            item.row.total = Some(asset_bytes);
                                            item.row.message = "下载完成，可安装".into();
                                        } else {
                                            item.row.phase = "available".into();
                                            item.row.message = if cached.message.is_empty() {
                                                format!("发现新版本 v{}", offer.manifest().version)
                                            } else {
                                                cached.message.clone()
                                            };
                                        }
                                        item.offer = Some(offer);
                                    }
                                    crate::update_manifest::VersionDisposition::Current => {
                                        item.row.latest = Some(verified.manifest().version.clone());
                                        item.row.phase = "current".into();
                                        item.row.message = "已是最新版本".into();
                                        item.row.notes = cached.notes.clone();
                                    }
                                }
                            }
                        }
                    } else if cached.phase == "current" && cached.latest.as_deref() == Some(cur_ver.as_str()) {
                        item.row.latest = cached.latest.clone();
                        item.row.phase = "current".into();
                        item.row.message = "已是最新版本".into();
                        item.row.notes = cached.notes.clone();
                    }
                }
                item
            })
            .collect();
        let (confirming, startup) = Gate::reserved();
        let state = Self {
            confirmation: Mutex::new(match pending_confirmation() {
                Some(message) => Confirmation { pending: true, running: false, message: message.into(), tun_prompt: false },
                None => Confirmation::default(),
            }),
            confirming,
            rolling_back: AtomicBool::new(false),
            checker: UpdateChecker::new().map_err(err)?,
            saved: Mutex::new(saved),
            persist_lock: Mutex::new(()),
            items: Mutex::new(items),
            pending: Mutex::new(None),
            checking: AtomicBool::new(false),
            transport_wait: AtomicBool::new(false),
            notice: AtomicBool::new(false),
            preparing: AtomicBool::new(false),
            recovery_needed: AtomicBool::new(false),
            recovery_bridge: Mutex::new(None),
            error: Mutex::<String>::default(),
        };
        Ok((state, startup))
    }
}

fn emit(app: &tauri::AppHandle) {
    let _ = app.emit_to("main", "software-update-changed", ());
}

pub fn view(app: &tauri::AppHandle) -> View {
    let s = app.state::<State>();
    let (auto_check, last_check) = {
        let saved = s.saved.lock().unwrap();
        (saved.auto_check, saved.last_check)
    };
    let mut rows = s
        .items
        .lock()
        .unwrap()
        .iter()
        .map(|i| i.row.clone())
        .collect::<Vec<_>>();
    if let Ok(v) = crate::windows::update_install::current_versions() {
        for r in &mut rows {
            r.current = if r.kind == UpdateKind::Client {
                v.app_version.clone()
            } else {
                v.core_version.clone()
            };
        }
    }
    let proposal = s.pending.lock().unwrap().as_ref().map(|p| p.view.clone());
    let mut confirmation = s.confirmation.lock().unwrap().clone();
    // core.stop can withdraw a pending prompt without a WebView command.
    if confirmation.tun_prompt && !app.state::<Host>().network.startup_tun_pending.load(Ordering::SeqCst) {
        confirmation = Confirmation::default();
    }
    let tun_only = confirmation.tun_prompt && !confirmation.running && pending_confirmation().is_none();
    let out = View {
        confirmation,
        tun_only,
        auto_check,
        last_check,
        checking: s.checking.load(Ordering::SeqCst),
        rows,
        preparing: proposal.is_some() || s.preparing.load(Ordering::SeqCst),
        proposal,
        notice: s.notice.load(Ordering::SeqCst),
        error: s.error.lock().unwrap().clone(),
    };
    out
}

fn persist(app: &tauri::AppHandle) -> Result<()> {
    persist_with_choice(app, None)
}

fn persist_with_choice(app: &tauri::AppHandle, choice: Option<bool>) -> Result<()> {
    let s = app.state::<State>();
    let _write = s.persist_lock.lock().unwrap();
    let cached_rows: Vec<CachedCheck> = {
        let items = s.items.lock().unwrap();
        items
            .iter()
            .filter_map(|i| match i.row.phase.as_str() {
                "available" | "downloaded" | "downloading" | "cancelling" | "installing" | "error" => {
                    let offer = i.offer.as_ref()?;
                    let exp = offer.verified().expected();
                    let mjson = std::str::from_utf8(offer.manifest_bytes()).ok()?.to_owned();
                    Some(CachedCheck {
                        kind: i.row.kind,
                        phase: "available".into(),
                        latest: i.row.latest.clone(),
                        message: format!("发现新版本 v{}", offer.manifest().version),
                        notes: i.row.notes.clone(),
                        release_id: Some(exp.release_id),
                        release_tag: Some(exp.release_tag),
                        manifest_json: Some(mjson),
                        signature_hex: Some(offer.signature_hex().to_owned()),
                    })
                }
                "current" => Some(CachedCheck {
                    kind: i.row.kind,
                    phase: "current".into(),
                    latest: i.row.latest.clone(),
                    message: i.row.message.clone(),
                    notes: i.row.notes.clone(),
                    release_id: None,
                    release_tag: None,
                    manifest_json: None,
                    signature_hex: None,
                }),
                _ => None,
            })
            .collect()
    };
    let host = app.state::<Host>();
    if let Some(auto_check) = choice {
        // Serialize with housekeeping and publish only the committed choice to the timer/UI.
        return s.saved.lock().unwrap().save_choice(&host.store, auto_check, cached_rows);
    }
    let saved = s.saved.lock().unwrap().clone();
    saved.save(&host.store, cached_rows)
}

pub fn settings(app: &tauri::AppHandle, auto_check: bool) -> Result<()> {
    persist_with_choice(app, Some(auto_check))?;
    emit(app);
    Ok(())
}

pub fn dismiss(app: &tauri::AppHandle) {
    app.state::<State>().notice.store(false, Ordering::SeqCst);
    emit(app);
}

// Serialize admission under items: neither the startup checker nor another row can
// replace a live offer while a download, Setup or the core bridge owns it.
fn ensure_idle(s: &State, items: &[Item]) -> Result<()> {
    if s.checking.load(Ordering::SeqCst) || s.preparing.load(Ordering::SeqCst)
        || s.pending.lock().unwrap().is_some()
        || s.confirming.busy()
        || items.iter().any(|i| i.row.busy())
    {
        return Err(Error::new("UPDATE_BUSY", "正在检查、下载或安装更新"));
    }
    Ok(())
}

fn ensure_update_allowed(app: &tauri::AppHandle) -> Result<()> {
    let s = app.state::<State>();
    let update_pending = {
        let c = s.confirmation.lock().unwrap();
        c.pending && !c.tun_prompt
    };
    if s.confirming.busy() || update_pending {
        return Err(Error::new("UPDATE_RECOVERY_PENDING", "请先完成上次确认或恢复"));
    }
    if let Some(message) = pending_confirmation() {
        confirmation(app, true, false, message);
        return Err(Error::new("UPDATE_RECOVERY_PENDING", message));
    }
    Ok(())
}

pub fn check(app: tauri::AppHandle, manual: bool) -> Result<()> {
    let s = app.state::<State>();
    {
        let items = s.items.lock().unwrap();
        ensure_idle(&s, &items)?;
        ensure_update_allowed(&app)?;
        s.checking.store(true, Ordering::SeqCst);
    }
    let deadline = Instant::now() + Duration::from_secs(90);
    emit(&app);
    tauri::async_runtime::spawn_blocking(move || {
        let s = app.state::<State>();
        let current = crate::windows::update_install::current_versions();
        if manual {
            s.checker.invalidate_bundles();
        }
        s.transport_wait.store(false, Ordering::SeqCst);
        for kind in [UpdateKind::Client, UpdateKind::Core] {
            // Keep the exact validated session with its own result. A new snapshot
            // (including a failed reacquisition) can never affect another row.
            let attempt = || -> Result<(CheckOutcome, UpdateTransport)> {
                let versions = current.as_ref().map_err(Clone::clone)?;
                let transport = tauri::async_runtime::block_on(
                    app.state::<Host>().network.update_transport_snapshot(deadline),
                ).inspect_err(|_| s.transport_wait.store(true, Ordering::SeqCst))?;
                let checker = s.checker.for_transport(transport.clone(), deadline).map_err(err)?;
                let outcome = checker.check(kind, versions).map_err(err)?;
                Ok((outcome, transport))
            };
            let result = match attempt() {
                Err(e) if e.code == "UPDATE_TRANSPORT_CHANGED" => attempt(),
                result => result,
            };
            let mut items = s.items.lock().unwrap();
            let Some(i) = items.iter_mut().find(|i| i.row.kind == kind) else { continue };
            let mut notify = None;
            match result {
                Ok((CheckOutcome::Available { offer, message }, transport)) => {
                    let digest = offer.digest().to_owned();
                    let same = i.row.offer.as_deref() == Some(&digest);
                    i.row.latest = Some(offer.manifest().version.clone());
                    if !same || !matches!(i.row.phase.as_str(), "error" | "downloaded") {
                        i.row.phase = "available".into();
                        i.row.message = format!("{}（{}）", message, transport.description());
                    }
                    i.row.offer = Some(digest.clone());
                    i.row.notes = offer.notes().map(str::to_owned);
                    i.row.size_bytes = Some(offer.manifest().asset.bytes);
                    if !same {
                        i.row.downloaded = false;
                        i.row.received = 0;
                        i.row.total = None;
                    }
                    i.offer = Some(offer);
                    i.transport = Some(transport);
                    notify = Some(digest);
                }
                Ok((CheckOutcome::Current { version, notes }, _)) => {
                    i.row.latest = Some(version);
                    i.row.phase = "current".into();
                    i.row.message = "已是最新版本".into();
                    i.row.notes = notes;
                    i.row.size_bytes = None;
                    i.row.offer = None;
                    i.offer = None;
                    i.transport = None;
                    i.row.downloaded = false;
                }
                Ok((CheckOutcome::Unavailable { reason }, _)) => {
                    i.row.phase = "unavailable".into();
                    i.row.message = reason;
                    i.row.notes = None;
                    i.row.size_bytes = None;
                    i.row.offer = None;
                    i.offer = None;
                    i.transport = None;
                    i.row.latest = None;
                    i.row.downloaded = false;
                }
                Err(e) => {
                    i.row.phase = "error".into();
                    i.row.message = e.message;
                    i.row.notes = None;
                    i.row.size_bytes = None;
                    i.row.latest = None;
                    i.row.offer = None;
                    i.offer = None;
                    i.transport = None;
                    i.row.downloaded = false;
                }
            }
            drop(items);
            if let Some(digest) = notify {
                let mut saved = s.saved.lock().unwrap();
                if !saved.notified.contains(&digest) {
                    saved.notified.push(digest);
                    if saved.notified.len() > 32 {
                        saved.notified.remove(0);
                    }
                    s.notice.store(true, Ordering::SeqCst);
                }
            }
            emit(&app);
        }
        s.saved.lock().unwrap().last_check = now();
        s.checking.store(false, Ordering::SeqCst);
        if let Err(e) = persist(&app) {
            *s.error.lock().unwrap() = e.message;
        }
        emit(&app);
    });
    Ok(())
}

pub fn download(app: tauri::AppHandle, digest: String, previous: Option<&str>) -> Result<String> {
    let s = app.state::<State>();
    let (kind, offer, cancel, id) = {
        let mut items = s.items.lock().unwrap();
        ensure_idle(&s, &items)?;
        ensure_update_allowed(&app)?;
        let i = items
            .iter_mut()
            .find(|i| i.row.offer.as_deref() == Some(&digest))
            .ok_or_else(|| Error::new("UPDATE_STALE", "更新信息已变化，请重新检查"))?;
        if !i.row.matches_task(previous) {
            return Err(Error::new("UPDATE_STALE", "更新任务已变化，请刷新后重试"));
        }
        if i.row.downloaded {
            return Err(Error::new("UPDATE_BUSY", "检查/下载已开始或已完成"));
        }
        let offer = i
            .offer
            .clone()
            .ok_or_else(|| Error::new("UPDATE_STALE", "缺少已校验更新信息"))?;
        s.error.lock().unwrap().clear();
        i.cancel = Arc::new(AtomicBool::new(false));
        i.row.phase = "downloading".into();
        i.row.message = "准备下载中…".into();
        i.row.received = 0;
        i.row.total = Some(offer.manifest().asset.bytes);
        (i.row.kind, offer, i.cancel.clone(), i.row.start_task(&digest, "download"))
    };
    emit(&app);
    let deadline = Instant::now() + Duration::from_secs(600);
    tauri::async_runtime::spawn_blocking(move || {
        let mut active_transport = None;
        let result = (|| {
            let current = crate::windows::update_install::current_versions()?;
            let state = app.state::<State>();
            let transport = tauri::async_runtime::block_on(async {
                let host = app.state::<Host>();
                tokio::select! {
                    result = host.network.update_transport_snapshot(deadline) => result,
                    _ = async {
                        while !cancel.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(150)).await;
                        }
                    } => Err(Error::new("UPDATE_CANCELLED", "下载已取消")),
                }
            })?;
            active_transport = Some(transport.clone());
            {
                let mut items = state.items.lock().unwrap();
                if let Some(i) = items
                    .iter_mut()
                    .find(|i| i.row.kind == kind && i.row.offer.as_deref() == Some(&digest))
                {
                    i.transport = Some(transport.clone());
                    if !cancel.load(Ordering::SeqCst) {
                        i.row.message = format!("下载中（{}）", transport.description());
                    }
                }
            }
            emit(&app);
            let checker = state
                .checker
                .for_transport(transport, deadline)
                .map_err(err)?
                .with_cancellation(cancel.clone());
            let cache = crate::windows::update_handoff::cache(&digest)?;
            let _guard = cache.guard()?;
            let path = cache.path().join("asset.exe");
            if path.exists() {
                cache.remove("asset.exe")?;
            }
            let saved = (|| {
                let mut last_progress = Instant::now();
                let downloaded = checker
                    .download(&offer, &current, &path, |p| {
                        if p.received_bytes < p.total_bytes && last_progress.elapsed() < Duration::from_millis(100) {
                            return !cancel.load(Ordering::SeqCst);
                        }
                        last_progress = Instant::now();
                        let mut items = state.items.lock().unwrap();
                        if let Some(i) = items.iter_mut().find(|i| {
                            i.row.kind == kind && i.row.offer.as_deref() == Some(&digest)
                        }) {
                            i.row.received = p.received_bytes;
                            i.row.total = Some(p.total_bytes);
                        }
                        drop(items);
                        emit(&app);
                        !cancel.load(Ordering::SeqCst)
                    })
                    .map_err(err)?;
                if downloaded.offer_digest != digest {
                    return Err(Error::new("UPDATE_STALE", "下载身份不一致"));
                }
                cache.write("manifest.json", offer.manifest_bytes(), 65536)?;
                cache.write("manifest.sig", offer.signature_hex().as_bytes(), 1024)?;
                checker.ensure_current().map_err(err)?;
                Ok(())
            })();
            if saved.is_err() {
                let _ = cache.remove("asset.exe");
            }
            saved
        })();
        let state = app.state::<State>();
        let mut items = state.items.lock().unwrap();
        let publication = active_transport
            .as_ref()
            .map(|t| t.publication_guard().map_err(err))
            .transpose();
        let result = result.and_then(|_| {
            if cancel.load(Ordering::SeqCst) {
                Err(Error::new("UPDATE_CANCELLED", "下载已取消"))
            } else if Instant::now() >= deadline {
                Err(Error::new("UPDATE_TIMEOUT", "下载超过总时限"))
            } else {
                publication.as_ref().map_err(Clone::clone).map(|_| ())
            }
        });
        let failed = result.is_err();
        if let Some(i) = items
            .iter_mut()
            .find(|i| i.row.kind == kind && i.row.offer.as_deref() == Some(&digest))
        {
            match result {
                Ok(()) => {
                    i.row.phase = "downloaded".into();
                    i.row.downloaded = true;
                    i.row.message = "下载完成，可安装".into();
                    i.row.set_status("succeeded");
                }
                Err(_) if cancel.load(Ordering::SeqCst) => {
                    i.row.phase = "available".into();
                    i.row.message = "下载已取消，可重新更新".into();
                    i.row.set_status("cancelled");
                    i.row.downloaded = false;
                    i.row.received = 0;
                }
                Err(e) => {
                    i.row.phase = "error".into();
                    i.row.message = e.message;
                    i.row.set_status("failed");
                    i.row.downloaded = false;
                }
            }
        }
        drop(publication);
        if failed {
            if let Ok(cache) = crate::windows::update_handoff::cache(&digest) {
                if let Ok(_guard) = cache.guard() {
                    let _ = cache.remove("asset.exe");
                }
            }
        }
        drop(items);
        emit(&app);
    });
    Ok(id)
}

pub fn cancel(app: &tauri::AppHandle, digest: &str, id: Option<&str>) -> Result<()> {
    let s = app.state::<State>();
    let mut items = s.items.lock().unwrap();
    let i = items.iter_mut()
        .find(|i| i.row.offer.as_deref() == Some(digest) && i.row.matches_task(id))
        .ok_or_else(|| Error::new("UPDATE_STALE", "更新任务已变化"))?;
    if i.row.phase == "cancelling" {
        return Ok(());
    }
    if i.row.downloaded && i.row.phase == "downloaded" {
        // The last chunk won. Revoke the download receipt so even a delayed
        // automatic install referring to it is rejected; retain verified bytes.
        i.row.message = "已取消自动安装，可手动更新".into();
        i.row.set_status("cancelled");
    } else if i.row.phase == "downloading" {
        i.cancel.store(true, Ordering::SeqCst);
        i.row.phase = "cancelling".into();
        i.row.message = "正在取消下载…".into();
        i.row.set_status("cancelling");
    } else {
        return Err(Error::new("UPDATE_NOT_CANCELLABLE", "当前任务不能取消"));
    }
    drop(items);
    emit(app);
    Ok(())
}

pub fn install(app: &tauri::AppHandle, digest: &str, previous: Option<&str>, automatic: bool) -> Result<String> {
    let h = app.state::<Host>();
    h.ensure_not_app_restarting()?;
    if h.core.is_none() {
        return Err(Error::new("UPDATE_SAVE", "内核不可用，请先恢复内核或退出 Kat 后使用完整安装程序"));
    }
    let s = app.state::<State>();
    let (offer, id) = {
        let mut items = s.items.lock().unwrap();
        ensure_idle(&s, &items)?;
        ensure_update_allowed(app)?;
        let i = items
            .iter_mut()
            .find(|i| i.row.offer.as_deref() == Some(digest) && i.row.downloaded)
            .ok_or_else(|| Error::new("UPDATE_STALE", "请先下载并确认同一版本"))?;
        if !i.row.permits_install(digest, previous, automatic) {
            return Err(Error::new("UPDATE_STALE", "下载任务已变化或已取消，请重新确认更新"));
        }
        let offer = i.offer.clone().ok_or_else(|| Error::new("UPDATE_STALE", "更新信息已变化"))?;
        s.error.lock().unwrap().clear();
        s.notice.store(false, Ordering::SeqCst);
        i.row.phase = "installing".into();
        i.row.message = match i.row.kind {
            UpdateKind::Client => "正在安装，请按 Windows 提示授权…",
            UpdateKind::Core => "正在安装，请按 Windows 提示授权，重启后可能需再次确认…",
        }.into();
        (offer, i.row.start_task(digest, "install"))
    };
    emit(app);
    // Hashing, UAC and process waits must never block update_state or the UI.
    let app = app.clone();
    let digest = digest.to_owned();
    let task_id = id.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut child = match launch_update(&digest, &offer) {
            Ok(child) => child,
            Err(e) => return install_failed(&app, &task_id, &e),
        };
        // Success requires this GUI to exit first. Never re-arm on a slow UAC.
        let status = child.wait();
        let message = if matches!(status, Ok(code) if code.code() == Some(1223)) {
            "已取消 Windows 授权，可重新点击更新"
        } else {
            "安装已取消或未能完成交接，请检查 Windows 授权及安装提示后重试"
        };
        install_failed(&app, &task_id, &Error::new("UPDATE_HANDOFF", message));
    });
    Ok(id)
}

fn install_failed(app: &tauri::AppHandle, id: &str, e: &Error) {
    let s = app.state::<State>();
    let mut items = s.items.lock().unwrap();
    if let Some(i) = items.iter_mut().find(|i| {
        i.row.matches_task(Some(id)) && i.row.phase == "installing"
    }) {
        i.row.phase = "error".into();
        i.row.message = e.message.clone();
        if e.code == "UPDATE_HASH" {
            i.row.downloaded = false;
            i.row.received = 0;
            i.row.message.push_str("，请重新下载更新");
        }
        i.row.set_status("failed");
    }
    drop(items);
    if let Some(message) = pending_confirmation() {
        confirmation(app, true, false, message);
    }
    emit(app);
}

fn launch_update(digest: &str, offer: &VerifiedOffer) -> Result<std::process::Child> {
    let root = crate::windows::security::require_installed()?;
    let current = crate::windows::update_install::current_versions()?;
    let verified = crate::update_manifest::verify(
        offer.manifest_bytes(),
        offer.signature_hex().as_bytes(),
        &offer.verified().expected(),
        &current,
    )
    .map_err(err)?;
    if verified.digest() != digest || verified.disposition() != crate::update_manifest::VersionDisposition::Newer {
        return Err(Error::new("UPDATE_STALE", "更新身份或版本已变化，请重新检查更新"));
    }
    let cache = crate::windows::update_handoff::cache(digest)
        .map_err(|_| Error::new("UPDATE_HASH", "更新缓存目录不可用"))?;
    let _guard = cache.guard().map_err(|_| Error::new("UPDATE_HASH", "更新缓存目录不可用"))?;
    let path = cache.path().join("asset.exe");
    let _asset_pin = pin_asset(
        &path,
        offer.manifest().asset.bytes,
        &offer.manifest().asset.sha256,
    )?;
    if offer.manifest().product == "kat-client" {
        // Only Setup's dedicated update mode reopens Kat. Ordinary /S is unchanged.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(
                windows_sys::Win32::UI::WindowsAndMessaging::ASFW_ANY,
            );
        }
        std::process::Command::new(&path)
            .args(["/S", "/KATUPDATE"])
            .spawn()
            .map_err(|_| Error::new("UPDATE_LAUNCH", "无法启动已校验安装程序"))
    } else {
        // The elevated core helper also consumes these two files, not just asset.exe.
        if cache.read("manifest.json", 65536).ok().flatten().as_deref() != Some(offer.manifest_bytes())
            || cache.read("manifest.sig", 130).ok().flatten().as_deref() != Some(offer.signature_hex().as_bytes())
        {
            return Err(Error::new("UPDATE_HASH", "内核更新清单缓存已变化"));
        }
        std::process::Command::new(root.join("kat-desktop.exe"))
            .args(["--core-update-bridge", digest])
            .spawn()
            .map_err(|_| Error::new("UPDATE_LAUNCH", "无法启动普通用户更新桥"))
    }
}

pub fn answer(app: &tauri::AppHandle, nonce: &str, accepted: bool) -> Result<()> {
    let s = app.state::<State>();
    let mut pending = s.pending.lock().unwrap();
    if !pending.as_ref().is_some_and(|p| p.view.nonce == nonce) {
        return Err(Error::new("UPDATE_STALE", "安装确认已失效"));
    }
    // Consume the nonce exactly once even if the receiver has already left.
    s.preparing.store(accepted, Ordering::SeqCst);
    let sent = pending.take().is_some_and(|p| p.answer.send(accepted).is_ok());
    if !sent {
        s.preparing.store(false, Ordering::SeqCst);
    }
    drop(pending);
    emit(app);
    if sent { Ok(()) } else { Err(Error::new("UPDATE_STALE", "安装程序已取消交接")) }
}

// The native peer, signed package and approved UAC event are checked before asking
// the WebView about unsaved edits. A reply grants no package or process authority.
fn preflight_handoff(
    app: &tauri::AppHandle,
    request: &crate::windows::update_handoff::Prepare,
    version: &str,
) -> Result<()> {
    let s = app.state::<State>();
    if app.state::<Host>().core.is_none() {
        return Err(Error::new("UPDATE_SAVE", "内核不可用，无法核对保存状态。请正常退出 Kat 后使用完整安装程序"));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    // Tray-only autostart may not have created a main WebView at all. There is then
    // no editor to consult; a hidden existing WebView still must answer normally.
    let headless = app.get_webview_window("main").is_none()
        && !app.state::<Host>().creating_main.load(Ordering::SeqCst);
    {
        let items = s.items.lock().unwrap();
        let rollback = matches!(request.kind.as_str(), "rollback" | "rollback-core");
        if s.confirming.busy() && !(rollback && s.rolling_back.load(Ordering::SeqCst)) {
            return Err(Error::new("UPDATE_BUSY", "上次安装确认仍在进行"));
        }
        let installing = items.iter().find(|i| i.row.phase == "installing");
        if let Some(i) = installing {
            let matches = match i.row.kind {
                UpdateKind::Client => request.kind == "client" && i.row.latest.as_deref() == Some(version),
                UpdateKind::Core => request.kind == "core" && i.row.offer == request.offer,
            };
            if !matches {
                return Err(Error::new("UPDATE_STALE", "交接版本与本次更新不一致"));
            }
        }
        let mut pending = s.pending.lock().unwrap();
        if pending.is_some() || s.preparing.load(Ordering::SeqCst) {
            return Err(Error::new("UPDATE_BUSY", "上次交接或恢复尚未完成"));
        }
        s.error.lock().unwrap().clear();
        if headless && installing.is_none() {
            s.preparing.store(true, Ordering::SeqCst);
            return Ok(());
        }
        *pending = Some(Pending {
            view: Proposal { nonce: request.nonce.clone(), kind: request.kind.clone(), version: version.into() },
            answer: tx,
        });
    }
    // A hidden WebView can be suspended. Wake it and re-announce the same nonce;
    // do not extend the deadline or interpret silence as consent.
    show_main(app);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        emit(app);
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(Duration::from_secs(2))) {
            Ok(true) => return Ok(()),
            Ok(false) => return Err(Error::new("UPDATE_CANCELLED", "请先保存或取消编辑，等待当前操作完成后再更新")),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
            Err(_) => {
                let mut pending = s.pending.lock().unwrap();
                pending.take();
                s.preparing.store(false, Ordering::SeqCst);
                return Err(Error::new("UPDATE_HANDOFF", "未能确认编辑状态，请打开主界面后重新更新"));
            }
        }
    }
}

fn start_listener(app: tauri::AppHandle) {
    let stop = app.state::<Host>().update_listener_stop.clone();
    std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            let p = match crate::windows::update_handoff::accept(&stop) {
                Ok(p) => p,
                Err(_) => return,
            };
            let result = (|| -> Result<()> {
                let request = crate::windows::update_handoff::read_prepare(p.0)?;
                let peer = crate::windows::update_handoff::verify_peer(p.0, true, &request.kind)?;
                let state = app.state::<State>();
                let result = (|| {
                    use crate::lifecycle::Handoff;
                    // Read once, before preflight sets preparing. A failed rollback
                    // lookup must abort, never fall through to ordinary shutdown.
                    let status = match request.kind.as_str() {
                        "uninstall" => None,
                        "client" if crate::windows::install_location::read()?.is_none() => None,
                        _ => crate::windows::update_install::pending_update()?,
                    };
                    let handoff = Handoff::verified(&request.kind,
                        status.as_ref().map(|p| (p.kind.as_str(), p.phase.as_str())))?;
                    if request.kind == "client" && status.as_ref().is_some_and(|p| p.app_version != peer.peer.version) {
                        return Err(Error::new("UPDATE_TRANSACTION", "安装包与交接版本不一致"));
                    }
                    let core = status.filter(|p| p.kind == "core")
                        .map(|p| (p.tx, (peer.peer.pid, peer.peer.stamp)));
                    preflight_handoff(&app, &request, &peer.peer.version)?;
                    // An ACK failure can race helper rollback and status cleanup.
                    *state.recovery_bridge.lock().unwrap() = core.as_ref().map(|(_, bridge)| *bridge);
                    match handoff {
                        Handoff::Rollback => tauri::async_runtime::block_on(prepare_rollback_shutdown(&app, core)),
                        Handoff::Save(policy) => tauri::async_runtime::block_on(prepare_shutdown(&app, core, policy)),
                    }
                })();
                if let Err(e) = result {
                    let mut error = state.error.lock().unwrap();
                    if error.is_empty() {
                        *error = e.message;
                    }
                    drop(error);
                    emit(&app);
                    return crate::windows::update_handoff::reply(
                        p.0, &request.nonce, "abort", Some(&e.code),
                    );
                }
                if let Err(e) = crate::windows::update_handoff::reply(p.0, &request.nonce, "ready", None)
                    .and_then(|_| crate::windows::update_handoff::ack(p.0, &request.nonce))
                {
                    tauri::async_runtime::block_on(recover_shutdown(&app));
                    return Err(e);
                }
                let a = app.clone();
                if app.run_on_main_thread(move || {
                    let host = a.state::<Host>();
                    host.lifecycle.quitting.store(true, Ordering::SeqCst);
                    host.update_listener_stop.store(true, Ordering::SeqCst);
                    a.cleanup_before_exit();
                    host._instance.lock().unwrap().take();
                    a.exit(0);
                }).is_err() {
                    tauri::async_runtime::block_on(recover_shutdown(&app));
                    return Err(Error::new("UPDATE_EXIT_FAILED", "无法安排正常退出"));
                }
                Ok(())
            })();
            if let Err(e) = result {
                *app.state::<State>().error.lock().unwrap() = e.message;
                emit(&app);
            }
            unsafe {
                windows_sys::Win32::System::Pipes::DisconnectNamedPipe(p.0);
            }
        }
    });
}

async fn prepare_shutdown(app: &tauri::AppHandle, core: Option<resume::CoreHandoff>, policy: crate::lifecycle::ShutdownPolicy) -> Result<()> {
    let h = app.state::<Host>();
    let Some(c) = &h.core else {
        app.state::<State>().preparing.store(false, Ordering::SeqCst);
        return Err(h.core_error.clone());
    };
    let admission = h.lifecycle.begin_update_shutdown(policy).inspect_err(|_| {
        app.state::<State>().preparing.store(false, Ordering::SeqCst);
    })?;
    emit(app);
    let mut shutdown_started = false;
    let result = async {
        let _control = h
            .control
            .try_lock()
            .map_err(|_| Error::new("UPDATE_BUSY", "原生操作尚未完成"))?;
        {
            let _settings = h
                .settings_lock
                .try_lock()
                .map_err(|_| Error::new("UPDATE_BUSY", "偏好保存尚未完成"))?;
            crate::preferences::intent(&h.store)?;
        }
        save_window_async(app).await;
        let status = c
            .request("status", serde_json::Value::Null, Duration::from_secs(5))
            .await?;
        resume::save(&h.store, now(), status["runtime"]["state"] == "running", core)?;
        shutdown_started = true;
        h.network.prepare_update_shutdown(admission).await
    }
    .await;
    if result.is_err() {
        if shutdown_started {
            recover_shutdown(app).await;
        } else {
            // No network/core mutation yet: do not try to restart a healthy or
            // unavailable core, and never consume another operation's resume file.
            h.lifecycle.app_restarting.store(false, Ordering::SeqCst);
            app.state::<State>().preparing.store(false, Ordering::SeqCst);
        }
    }
    result
}

async fn recover_shutdown(app: &tauri::AppHandle) {
    let h = app.state::<Host>();
    let recovered = if let Some(c) = &h.core {
        let previous = c.snapshot();
        let result = c.resume_after_update_failure().await;
        // Publication can precede a failed hello. Also revisit an unfinished
        // retirement if a later retry is already on the replacement instance.
        h.network.finish_recovered_epoch(!previous.same_instance(&c.snapshot())).await.and(result)
    } else {
        Err(Error::new("CORE_UPDATE_RECOVERY_PENDING", "内核恢复未确认"))
    };
    if recovered.is_ok() {
        let bridge = app.state::<State>().recovery_bridge.lock().unwrap().take();
        let keep_stopped = resume_stopped(&h.store, bridge).unwrap_or(true);
        let plan = (!keep_stopped).then(|| crate::preferences::intent(&h.store))
            .transpose().map(|i| i.map(crate::preferences::startup_plan));
        if let Err(e) = h.network.resume_update_network(plan).await {
            *app.state::<State>().error.lock().unwrap() = e.message;
        }
        h.lifecycle.app_restarting.store(false, Ordering::SeqCst);
        app.state::<State>()
            .preparing
            .store(false, Ordering::SeqCst);
    } else {
        *app.state::<State>().error.lock().unwrap() =
            "状态保存或退出尚未确认；程序未替换，保持安全断网。请勿强制退出，稍后重试恢复。".into();
        app.state::<State>().recovery_needed.store(true, Ordering::SeqCst);
    }
    emit(app);
    show_main(app);
}

pub fn start(app: tauri::AppHandle) {
    let icon_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let ver = env!("CARGO_PKG_VERSION").to_owned();
        let need = {
            let s = icon_app.state::<State>();
            let mut saved = s.saved.lock().unwrap();
            if saved.icon_refreshed_version != ver {
                saved.icon_refreshed_version = ver;
                true
            } else {
                false
            }
        };
        if need {
            super::refresh_shell_icons();
            let _ = persist(&icon_app);
        }
    });
    start_listener(app.clone());
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        // Don't spend the first check while startup still owns confirmation. Wait
        // only for its admission slot, never retry a cancelled authorization here.
        app.state::<State>().confirming.wait_idle().await;
        let mut startup = true;
        let mut readiness_retries = 0;
        loop {
            let due = {
                let s = app.state::<State>();
                let saved = s.saved.lock().unwrap();
                saved.auto_check && (startup || now().saturating_sub(saved.last_check) >= 86400)
            };
            if due {
                let admitted = check(app.clone(), false).is_ok();
                // A pending install can still require an explicit retry. Keep the
                // initial opportunity, but count a concurrent manual check too.
                if admitted || app.state::<State>().checking.load(Ordering::SeqCst) {
                    startup = false;
                }
            } else {
                startup = false;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            if readiness_retries < 3 {
                let s = app.state::<State>();
                if s.transport_wait.load(Ordering::SeqCst) && !s.checking.load(Ordering::SeqCst) {
                    startup = true;
                    readiness_retries += 1;
                }
            }
        }
    });
}

fn pin_asset(path: &std::path::Path, bytes: u64, hash: &str) -> Result<std::fs::File> {
    use sha2::{Digest, Sha256};
    use std::{
        io::Read,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x00200000)
        .open(path)
        .map_err(|_| Error::new("UPDATE_HASH", "无法固定下载文件"))?;
    let mut info = windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
    if unsafe {
        windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle(
            f.as_raw_handle(),
            &mut info,
        )
    } == 0
        || info.dwFileAttributes & 0x410 != 0
        || info.nNumberOfLinks != 1
        || f.metadata()
            .map_err(|_| Error::new("UPDATE_HASH", "无法读取下载属性"))?
            .len()
            != bytes
    {
        return Err(Error::new("UPDATE_HASH", "下载文件形态或长度已变化"));
    }
    let mut sha = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| Error::new("UPDATE_HASH", "无法读取下载文件"))?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
    }
    if hex::encode(sha.finalize()) != hash {
        return Err(Error::new("UPDATE_HASH", "下载文件已变化，不会执行"));
    }
    Ok(f)
}

pub async fn complete_pending(app: &tauri::AppHandle) -> Result<()> {
    let pending = crate::lifecycle::trace("finalize.pending", async {
        crate::windows::update_install::pending_update()
    })
    .await?;
    let Some(p) = pending else {
        return Ok(());
    };
    if p.phase != "awaiting_health" {
        return Err(Error::new(
            "UPDATE_RECOVERY_PENDING",
            "上次更新尚未恢复，请使用 Setup 完成受保护恢复；暂不开始新更新",
        ));
    }
    let h = app.state::<Host>();
    let _health_control = tokio::time::timeout(Duration::from_secs(20), h.control.lock())
        .await
        .map_err(|_| Error::new("UPDATE_BUSY", "网络操作进行中，请稍后重试确认"))?;
    let health = async {
        let h = app.state::<Host>();
        let core = h.core.as_ref().ok_or_else(|| h.core_error.clone())?;
        // Allow freshly restarted core brief warm-up retries before judging EOF/health failure.
        let mut hello_res = Err(Error::new("UPDATE_HEALTH", "更新后内核尚未就绪"));
        for attempt in 0..6 {
            if !matches!(*core.life().borrow(), crate::supervisor::Life::Exited(_)) {
                hello_res = crate::lifecycle::trace("finalize.hello", core.hello()).await;
                if hello_res.is_ok() {
                    break;
                }
            }
            if attempt < 5 {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        }
        if matches!(*core.life().borrow(), crate::supervisor::Life::Exited(_)) {
            return Err(Error::new(
                "UPDATE_HEALTH",
                "更新后内核连接已断开（EOF），不能视为健康",
            ));
        }
        let hello = hello_res?;
        let current = crate::lifecycle::trace("finalize.identity", async {
            crate::windows::update_install::current_versions()
        })
        .await?;
        if hello["core_version"].as_str() != Some(p.core_version.as_str())
            || current.core_sha256 != p.core_sha256
            || hello["protocol"] != serde_json::json!(1)
            || !hello["capabilities"]
                .as_array()
                .is_some_and(|a| a.iter().any(|c| c == "host.prepare-update.v1"))
        {
            return Err(Error::new("UPDATE_HEALTH", "更新后组件版本或接口能力不符"));
        }
        let doc = crate::lifecycle::trace(
            "finalize.document",
            core.request("document.get", serde_json::Value::Null, Duration::from_secs(10)),
        )
        .await?;
        crate::document::AcceptedDocument::from_reply(&doc)?;
        let status = crate::lifecycle::trace(
            "finalize.status",
            core.request("status", serde_json::Value::Null, Duration::from_secs(10)),
        )
        .await?;
        if status["runtime"]["state"] == "error"
            || matches!(*core.life().borrow(), crate::supervisor::Life::Exited(_))
        {
            return Err(Error::new("UPDATE_HEALTH", "更新后内核启动失败或连接异常"));
        }
        Ok(())
    }
    .await;
    if let Err(e) = health {
        // Keep cleanup serialized. Release control before the bridge calls back
        // into prepare_rollback_shutdown, not the confirmation admission lease.
        crate::lifecycle::trace("startup.cleanup", h.network.cleanup()).await?;
        drop(_health_control);
        if h.core.is_none() {
            return Err(Error::new("UPDATE_RECOVERY_PENDING", "内核不可用，请正常退出 Kat 后使用完整安装程序恢复"));
        }
        let s = app.state::<State>();
        s.rolling_back.store(true, Ordering::SeqCst);
        confirmation(app, true, true, "更新后健康检查未通过，请按 Windows 提示授权回滚");
        super::prepare_uac_window(app);
        let tx = p.tx;
        let rollback = tokio::task::spawn_blocking(move || {
            crate::windows::update_bridge::request_rollback(&tx)
        }).await;
        s.rolling_back.store(false, Ordering::SeqCst);
        rollback.map_err(|_| Error::new("UPDATE_HEALTH", "回滚任务中断，恢复材料已保留"))??;
        return Err(e);
    }
    drop(_health_control);
    super::prepare_uac_window(app);
    let tx = p.tx.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        crate::windows::update_bridge::elevate("--update-finalize", &tx)
    })
    .await
    .map_err(|_| Error::new("UPDATE_HEALTH", "更新确认尚未完成，恢复材料已保留"))?;
    result?;
    if p.kind == "core" {
        // Already committed. A cleanup failure cannot authorize a replay: the
        // next ordinary launch has neither this tx nor this handoff parent.
        let _ = resume::confirmed(&h.store, &p.tx);
    }
    super::refresh_shell_icons();
    let s = app.state::<State>();
    *s.error.lock().unwrap() = String::new();
    if let Ok(v) = crate::windows::update_install::current_versions() {
        let mut items = s.items.lock().unwrap();
        for item in items.iter_mut() {
            let cur_ver = if item.row.kind == UpdateKind::Client {
                v.app_version.clone()
            } else {
                v.core_version.clone()
            };
            item.row.current = cur_ver.clone();
            if item.row.latest.as_deref() == Some(cur_ver.as_str()) {
                item.row.phase = "current".into();
                item.row.message = "已是最新版本".into();
                item.row.offer = None;
                item.row.downloaded = false;
                item.offer = None;
            }
        }
        drop(items);
        let _ = persist(app);
    }
    emit(app);
    Ok(())
}

fn confirmation(app: &tauri::AppHandle, pending: bool, running: bool, message: &str) {
    *app.state::<State>().confirmation.lock().unwrap() = Confirmation {
        pending,
        running,
        message: message.into(),
        tun_prompt: false,
    };
    emit(app);
}

pub fn set_startup_tun_pending(app: &tauri::AppHandle, pending: bool) {
    app.state::<Host>().network.startup_tun_pending.store(pending, Ordering::SeqCst);
    if !pending {
        let s = app.state::<State>();
        let mut c = s.confirmation.lock().unwrap();
        if c.tun_prompt {
            *c = Confirmation::default();
            drop(c);
            emit(app);
        }
    }
}

async fn restore_startup_tun(app: &tauri::AppHandle) -> Result<()> {
    let h = app.state::<Host>();
    if !h.network.startup_tun_pending.load(Ordering::SeqCst) {
        return Ok(());
    }
    if h.lifecycle.quitting.load(Ordering::SeqCst)
        || h.lifecycle.app_restarting.load(Ordering::SeqCst)
    {
        return Err(Error::new("CORE_BUSY", "正在退出或重启"));
    }
    if h.network
        .status()
        .await
        .is_ok_and(|n| n.tun.enabled || (n.tun.intent && n.tun.state == "waiting_network"))
    {
        h.network.startup_tun_pending.store(false, Ordering::SeqCst);
        return Ok(());
    }
    // The status request can yield to an explicit OFF. Do not start UAC for a
    // withdrawn intent; once started, the native attempt number protects it.
    if !h.network.startup_tun_pending.load(Ordering::SeqCst) {
        return Ok(());
    }
    let result = crate::lifecycle::trace(
        "startup.tun",
        h.network.startup_tun(
            &h.control,
            &h.lifecycle.quitting,
            &h.lifecycle.app_restarting,
        ),
    )
    .await;
    h.record(crate::safe_log::HostEvent::Startup, &result);
    let _ = app.emit("network-changed", ());
    match result {
        Ok(_) => {
            h.network.startup_tun_pending.store(false, Ordering::SeqCst);
            Ok(())
        }
        Err(e) => {
            if !matches!(
                e.code.as_str(),
                "UAC_DENIED" | "TUN_WAITING_AUTHORIZATION" | "UAC_FAILED"
            ) {
                h.network.startup_tun_pending.store(false, Ordering::SeqCst);
                let _ = app.emit(
                    "network-recovery-required",
                    crate::tun_diagnostics::safe_event(&e),
                );
            }
            Err(e)
        }
    }
}

pub(super) fn confirm_install(app: tauri::AppHandle, reservation: Reservation) -> Result<()> {
    let s = app.state::<State>();
    let h = app.state::<Host>();
    if h.lifecycle.quitting.load(Ordering::SeqCst)
        || h.lifecycle.app_restarting.load(Ordering::SeqCst)
    {
        return Err(Error::new("UPDATE_BUSY", "正在退出或重启"));
    }
    let visible_retry = {
        let mut c = s.confirmation.lock().unwrap();
        if c.pending {
            c.running = true;
            true
        } else {
            false
        }
    };
    if visible_retry {
        emit(&app);
    }
    let worker = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut task = tauri::async_runtime::spawn(async move {
            complete_pending(&worker).await?;
            restore_startup_tun(&worker).await
        });
        let first = tokio::time::timeout(Duration::from_secs(90), &mut task).await;
        let result = match first {
            Ok(v) => v,
            Err(_) => {
                confirmation(
                    &app,
                    true,
                    true,
                    "管理员确认等待超时；网络开关与退出仍可用。原确认结束前不会并发重试，请检查 Windows 授权窗口",
                );
                task.await
            }
        }
        .unwrap_or_else(|_| Err(Error::new("UPDATE_HEALTH", "安装确认任务中断，恢复材料已保留")));
        let update_message = pending_confirmation();
        let tun_pending = app.state::<Host>().network.startup_tun_pending.load(Ordering::SeqCst);
        let pending = update_message.is_some() || tun_pending;
        let prefix = update_message.unwrap_or("恢复 TUN 需要管理员授权");
        let message = match result {
            Ok(()) => {
                if pending {
                    prefix.to_owned()
                } else {
                    String::new()
                }
            }
            Err(e) => {
                if pending {
                    format!(
                        "{}。{}",
                        prefix,
                        if matches!(
                            e.code.as_str(),
                            "UAC_DENIED" | "TUN_WAITING_AUTHORIZATION" | "UAC_FAILED"
                        ) {
                            "Windows 授权已取消或未获批准，本次操作未完成"
                        } else {
                            e.message.as_str()
                        }
                    )
                } else {
                    String::new()
                }
            }
        };
        let s = app.state::<State>();
        let _items = s.items.lock().unwrap();
        drop(reservation);
        *s.confirmation.lock().unwrap() = Confirmation {
            pending, running: false, message, tun_prompt: tun_pending && update_message.is_none(),
        };
        emit(&app);
    });
    Ok(())
}

pub fn keep_core_stopped(store: &Store) -> Result<bool> {
    // installed_handoff::receive has already authenticated this exact parent.
    let parent = (|| {
        let mut args = std::env::args().skip(1);
        if args.next()? != "--installed-handoff" { return None; }
        Some((args.next()?.parse().ok()?, args.next()?.parse().ok()?))
    })();
    resume_stopped(store, parent)
}

fn resume_stopped(store: &Store, parent: Option<resume::Bridge>) -> Result<bool> {
    resume::keep_stopped(store, now(), parent, || {
        Ok(crate::windows::update_install::pending_update()?.map(|p| (p.kind, p.tx, p.phase)))
    })
}

pub async fn recover(app: &tauri::AppHandle) -> Result<()> {
    let s = app.state::<State>();
    if s.pending.lock().unwrap().is_some() {
        return Err(Error::new("UPDATE_BUSY", "正在核对编辑状态"));
    }
    if !s.preparing.load(Ordering::SeqCst) {
        let reservation = {
            let items = s.items.lock().unwrap();
            ensure_idle(&s, &items)?;
            s.confirming.retry().ok_or_else(|| Error::new("UPDATE_BUSY", "上次确认仍在进行"))?
        };
        return confirm_install(app.clone(), reservation);
    }
    let h = app.state::<Host>();
    let _control = h
        .control
        .try_lock()
        .map_err(|_| Error::new("UPDATE_BUSY", "原生操作尚未完成"))?;
    if !s.recovery_needed.swap(false, Ordering::SeqCst) {
        return Err(Error::new("UPDATE_BUSY", "正在交接，请稍候"));
    }
    s.error.lock().unwrap().clear();
    recover_shutdown(app).await;
    Ok(())
}

async fn prepare_rollback_shutdown(app: &tauri::AppHandle, core: Option<resume::CoreHandoff>) -> Result<()> {
    let h = app.state::<Host>();
    if let Err(e) = h.lifecycle.begin_rollback_shutdown() {
        app.state::<State>().preparing.store(false, Ordering::SeqCst);
        return Err(e);
    }
    emit(app);
    let _control = h.control.lock().await;
    if let Some((tx, bridge)) = core {
        if let Err(e) = resume::bind_rollback(&h.store, now(), &tx, bridge) {
            h.lifecycle.app_restarting.store(false, Ordering::SeqCst);
            app.state::<State>().preparing.store(false, Ordering::SeqCst);
            emit(app);
            return Err(e);
        }
    }
    save_window_async(app).await;
    if let Err(e) = h.network.prepare_rollback_cleanup().await {
        h.lifecycle.app_restarting.store(false, Ordering::SeqCst);
        app.state::<State>()
            .preparing
            .store(false, Ordering::SeqCst);
        emit(app);
        return Err(e);
    }
    if let Some(c) = &h.core {
        c.shutdown().await;
    }
    if let Err(e) = h.network.finish_recovered_epoch(true).await {
        drop(_control);
        recover_shutdown(app).await;
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod task_tests {
    use super::*;

    #[test]
    fn only_the_matching_successful_download_can_continue_automatically() {
        let mut row = Row::new(UpdateKind::Client);
        row.offer = Some("offer".into());
        row.downloaded = true;
        assert!(!row.permits_install("offer", None, true));
        assert!(row.permits_install("offer", None, false));
        let first = row.start_task("offer", "download");
        row.set_status("succeeded");
        assert!(row.permits_install("offer", Some(&first), true));
        row.set_status("cancelled");
        assert!(!row.permits_install("offer", Some(&first), true));
        assert!(row.permits_install("offer", Some(&first), false));
        let second = row.start_task("offer", "install");
        assert_ne!(first, second);
        row.message = "授权已取消".into();
        row.set_status("failed");
        row.phase = "available".into();
        row.message = "有可用更新".into();
        assert_eq!(row.task.as_ref().unwrap().message, "授权已取消");
        assert!(!row.permits_install("offer", Some(&first), false));
        assert!(!row.permits_install("offer", Some(&second), true));
        assert!(row.permits_install("offer", Some(&second), false));
    }
}
