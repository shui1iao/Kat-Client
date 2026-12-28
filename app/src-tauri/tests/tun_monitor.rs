//! Test-only I/O dependency seam exercising the exact production `tun_operation.rs` implementation.
use kat_host::{
    core_tun_journal::RecoveryReport,
    error::{Error, Result},
    service_protocol::ServiceRequest,
    supervisor::Life,
    tun_diagnostics::{Detail, Phase, Stage},
};
pub use kat_host::{
    lifecycle, preferences, service_protocol, supervisor, tray_controls, tun_diagnostics, user_store,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};

mod identity {
    use std::{fs, path::PathBuf, sync::atomic::{AtomicUsize, Ordering}};

    struct Workspace(PathBuf);
    impl Workspace {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            loop {
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                let dir = std::env::temp_dir().join(format!("kat-tun-monitor-test-{}-{id}", std::process::id()));
                match fs::create_dir(&dir) {
                    Ok(()) => return Self(dir),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("cannot create TUN test workspace: {e}"),
                }
            }
        }
    }
    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // These current-thread Tokio tests must not replace another test's open
    // intent file. Keep a stable root per thread, like the mock service report.
    thread_local! { static ROOT: Workspace = Workspace::new(); }
    pub fn workspace() -> kat_host::error::Result<PathBuf> {
        Ok(ROOT.with(|root| root.0.clone()))
    }
}

#[test]
fn concurrent_tests_keep_distinct_stable_workspaces() {
    let root = identity::workspace().unwrap();
    let other = std::thread::spawn(|| identity::workspace().unwrap()).join().unwrap();
    assert_ne!(root, other);
    assert_eq!(identity::workspace().unwrap(), root);
    assert!(root.is_dir());
}

mod proxy {
    pub type FallbackGuard = u64;
    thread_local! { pub static GENERATION: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
    pub fn fallback_guard() -> kat_host::error::Result<FallbackGuard> { Ok(GENERATION.get()) }
    pub fn restored_guard(_: Option<&FallbackGuard>) -> kat_host::error::Result<FallbackGuard> { fallback_guard() }
    thread_local! { pub static ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    pub fn enabled() -> kat_host::error::Result<bool> { Ok(ON.get()) }
    pub fn poll_enabled() -> kat_host::error::Result<bool> { enabled() }
    pub fn restore() -> kat_host::error::Result<()> {
        ON.set(false);
        Ok(())
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct SwitchLike {
    enabled: bool,
}
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct NetworkStatus {
    enabled: bool,
    system_proxy: SwitchLike,
    tun: SwitchStatus,
}

struct MockSnapshot {
    updating: bool,
}
impl MockSnapshot {
    fn update_pending(&self) -> bool {
        self.updating
    }
}

#[derive(Clone)]
struct MockCore {
    controller: Arc<SharedCoreState>,
    life_rx: watch::Receiver<Life>,
}
struct SharedCoreState {
    elevated: AtomicBool,
    status_reads: AtomicUsize,
    status_error: AtomicBool,
    tun_state: Mutex<&'static str>,
    cleanup_complete: AtomicBool,
    cleanup_pending: AtomicBool,
    trace: Mutex<Vec<&'static str>>,
}
impl MockCore {
    fn native_status(&self) -> Value {
        let st = *self.controller.tun_state.lock().unwrap();
        let cc = self.controller.cleanup_complete.load(Ordering::SeqCst);
        json!({
            "enabled": st == "on" && !cc,
            "state": st,
            "cleanup_complete": cc,
            "cleanup_pending": self.controller.cleanup_pending.load(Ordering::SeqCst),
            "interfaces_clean": cc,
            "wfp_clean": cc
        })
    }
    fn elevated(&self) -> bool {
        self.controller.elevated.load(Ordering::SeqCst)
    }
    fn life(&self) -> &watch::Receiver<Life> {
        &self.life_rx
    }
    fn snapshot(&self) -> MockSnapshot {
        MockSnapshot { updating: false }
    }
    async fn restart_process(&self, _grace: Duration) -> Result<()> {
        Ok(())
    }
    async fn request(&self, method: &str, _params: Value, _timeout: Duration) -> Result<Value> {
        match method {
            "network.tun.status" => {
                self.controller.status_reads.fetch_add(1, Ordering::SeqCst);
                if self.controller.status_error.load(Ordering::SeqCst) {
                    return Err(Error::new("PIPE_IO", "test status failure"));
                }
                let s = self.native_status();
                self.controller.trace.lock().unwrap().push(if s["enabled"] == true {
                    "monitor_reads_on"
                } else {
                    "monitor_reads_off"
                });
                Ok(s)
            }
            "network.egress.get" => Ok(json!({"enabled": false})),
            "status" => Ok(json!({"runtime": {"state": "running"}})),
            "core.start" => Ok(json!({})),
            _ => Ok(json!({})),
        }
    }
}

mod inner {
    use super::*;
    thread_local! {
        static SERVICE_REPORT: std::cell::RefCell<Option<RecoveryReport>> = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn set_service_report(report: Option<RecoveryReport>) {
        SERVICE_REPORT.with(|slot| *slot.borrow_mut() = report);
    }
    pub(super) async fn call(_request: ServiceRequest) -> Result<Value> {
        let rep = SERVICE_REPORT.with(|slot| slot.borrow().clone()).unwrap_or(RecoveryReport {
            cleanup_complete: true,
            cleanup_pending: false,
            restored: 0,
            conflicts: 0,
            pending: 0,
            safe_code: String::new(),
        });
        Ok(json!({ "core_tun_recovery": rep }))
    }
    pub(super) struct NetworkController {
        pub operation: AsyncMutex<()>,
        pub tun_attempt: AtomicU64,
        pub desired_tun: AtomicBool,
        pub tun_engaged: AtomicBool,
        pub tun_commit_confirmed: AtomicBool,
        pub last_tun: Mutex<Option<(std::time::Instant, SwitchStatus)>>,
        pub tray: Mutex<tray_controls::MenuState>,
        pub tun_safety_stop: AtomicBool,
        pub tun_fallback_ready: AtomicBool,
        pub lifecycle: lifecycle::LifecycleFlags,
        pub settings_lock: Mutex<()>,
        pub base_recovery: Mutex<Option<BaseRecovery>>,
        pub last_proxy: Mutex<Option<bool>>,
        pub fallback_events: AtomicUsize,
        pub endpoint_error: AtomicBool,
        pub busy: AtomicBool,
        pub write_gate: Mutex<Option<oneshot::Receiver<()>>>,
        pub proxy_declined: AtomicBool,
        pub quit_waiting: AtomicBool,
        pub tun_error: Mutex<Option<String>>,
        pub core: Option<MockCore>,
        pub core_state: Arc<SharedCoreState>,
        pub active: AtomicBool,
        pub owned: AtomicBool,
        pub running: AtomicBool,
        pub unsettled: AtomicBool,
        pub enables: AtomicUsize,
        pub disables: AtomicUsize,
        pub enable_error: Mutex<Option<&'static str>>,
        pub commit_gate: Mutex<Option<oneshot::Receiver<()>>>,
        pub settled_gate: Mutex<Option<oneshot::Receiver<()>>>,
    }
    impl NetworkController {
        pub fn fixture(desired: bool, active: bool) -> Self {
            let core_state = Arc::new(SharedCoreState {
                elevated: AtomicBool::new(active || desired),
                status_reads: AtomicUsize::new(0),
                status_error: AtomicBool::new(false),
                tun_state: Mutex::new(if active { "on" } else { "off" }),
                cleanup_complete: AtomicBool::new(!active),
                cleanup_pending: AtomicBool::new(false),
                trace: Mutex::new(vec![]),
            });
            let (_tx, life_rx) = watch::channel(Life::Ready);
            let core = MockCore {
                controller: core_state.clone(),
                life_rx,
            };
            Self {
                operation: AsyncMutex::new(()),
                tun_attempt: AtomicU64::new(0),
                desired_tun: AtomicBool::new(desired),
                tun_engaged: AtomicBool::new(active),
                tun_commit_confirmed: AtomicBool::new(active),
                last_tun: Mutex::new(None),
                tray: Mutex::new(tray_controls::MenuState::default()),
                tun_safety_stop: AtomicBool::new(false),
                tun_fallback_ready: AtomicBool::new(false),
                lifecycle: Default::default(),
                settings_lock: Default::default(),
                base_recovery: Mutex::new(None),
                last_proxy: Mutex::new(None),
                fallback_events: AtomicUsize::new(0),
                endpoint_error: AtomicBool::new(false),
                busy: AtomicBool::new(false),
                write_gate: Mutex::new(None),
                proxy_declined: AtomicBool::new(false),
                quit_waiting: AtomicBool::new(false),
                tun_error: Mutex::new(None),
                core: Some(core),
                core_state,
                active: AtomicBool::new(active),
                owned: AtomicBool::new(true),
                running: AtomicBool::new(true),
                unsettled: AtomicBool::new(false),
                enables: AtomicUsize::new(0),
                disables: AtomicUsize::new(0),
                enable_error: Mutex::new(None),
                commit_gate: Mutex::new(None),
                settled_gate: Mutex::new(None),
            }
        }
        fn event(&self, e: &'static str) {
            self.core_state.trace.lock().unwrap().push(e);
        }
        fn tun_failure(&self, _phase: Phase, _e: &Error, _stage: Stage) {}
        async fn endpoint(&self, _kind: &str) -> Result<u16> {
            self.event("endpoint");
            if self.busy.load(Ordering::SeqCst) { return Err(Error::new("CORE_BUSY", "no permit")); }
            if self.endpoint_error.load(Ordering::SeqCst) {
                return Err(Error::new("CORE_NOT_READY", "entry unavailable"));
            }
            Ok(7890)
        }
        async fn proxy_set_unlocked(&self, enabled: bool, guard: Option<&proxy::FallbackGuard>, automatic: bool) -> Result<NetworkStatus> {
            assert!(automatic);
            if guard.is_some_and(|g| *g != proxy::GENERATION.get()) {
                return Err(Error::new("PROXY_CONFLICT", "external takeover"));
            }
            self.event("proxy_write");
            let gate = self.write_gate.lock().unwrap().take();
            if let Some(rx) = gate { rx.await.unwrap(); }
            proxy::ON.set(true);
            self.remember_proxy(&SwitchStatus::on());
            Ok(NetworkStatus {
                enabled: false,
                system_proxy: SwitchLike { enabled },
                tun: SwitchStatus::off(),
            })
        }
        async fn drain_previous_watchdog(&self) -> Result<()> {
            Ok(())
        }
        async fn ensure_core_mutation_settled(&self) -> Result<()> {
            let gate = self.settled_gate.lock().unwrap().take();
            if let Some(g) = gate {
                self.event("user_has_operation_before_settled");
                g.await.unwrap();
            }
            if self.unsettled.load(Ordering::SeqCst) {
                return Err(Error::new(
                    "CORE_MUTATION_UNCERTAIN",
                    "test boundary remains unknown",
                ));
            }
            Ok(())
        }
        async fn tun_enable_unlocked(&self) -> Result<()> {
            self.enables.fetch_add(1, Ordering::SeqCst);
            self.core_state.elevated.store(true, Ordering::SeqCst);
            self.tun_commit_confirmed.store(false, Ordering::SeqCst);
            self.tun_engaged.store(true, Ordering::SeqCst);
            self.event("enable_before_commit");
            let gate = self.commit_gate.lock().unwrap().take();
            if let Some(g) = gate {
                g.await.unwrap();
            }
            if let Some(code) = *self.enable_error.lock().unwrap() {
                if code == "WAITING_NETWORK" {
                    self.core_state.elevated.store(true, Ordering::SeqCst);
                    *self.core_state.tun_state.lock().unwrap() = "waiting_network";
                    self.core_state.cleanup_complete.store(true, Ordering::SeqCst);
                }
                return Err(Error::new(code, "test I/O result"));
            }
            self.active.store(true, Ordering::SeqCst);
            self.owned.store(true, Ordering::SeqCst);
            self.tun_engaged.store(true, Ordering::SeqCst);
            self.core_state.elevated.store(true, Ordering::SeqCst);
            *self.core_state.tun_state.lock().unwrap() = "on";
            self.core_state
                .cleanup_complete
                .store(false, Ordering::SeqCst);
            self.confirm_tun_commit(&self.core.as_ref().unwrap().native_status());
            self.event("commit_on");
            Ok(())
        }
        async fn tun_disable_unlocked(&self) -> Result<()> {
            self.desired_tun.store(false, Ordering::SeqCst);
            if service_protocol::cleanup_service(
                self.owned.load(Ordering::SeqCst),
                self.running.load(Ordering::SeqCst),
            )? {
                self.disables.fetch_add(1, Ordering::SeqCst);
                self.event("disable_owned");
                self.active.store(false, Ordering::SeqCst);
                if self.core_state.cleanup_pending.load(Ordering::SeqCst) {
                    *self.core_state.tun_state.lock().unwrap() = "stopping";
                    self.tun_engaged.store(true, Ordering::SeqCst);
                    return Err(Error::new("RECOVERY_PENDING", "async withdrawal"));
                }
                self.tun_engaged.store(false, Ordering::SeqCst);
                *self.core_state.tun_state.lock().unwrap() = "off";
                self.core_state.cleanup_complete.store(true, Ordering::SeqCst);
            }
            self.owned.store(false, Ordering::SeqCst);
            Ok(())
        }
        async fn status_unlocked(&self) -> Result<NetworkStatus> {
            let mut tun = reported_tun(&self.core.as_ref().unwrap().native_status());
            tun.intent = self.desired_tun.load(Ordering::SeqCst);
            self.remember_tun(&tun);
            let en = self.active.load(Ordering::SeqCst);
            Ok(NetworkStatus {
                enabled: en,
                system_proxy: SwitchLike { enabled: !en },
                tun,
            })
        }
        pub async fn run_monitor_once(&self) -> Option<Error> {
            self.monitor_once(&|base_restored| {
                assert!(self.operation.try_lock().is_err());
                self.project_tray(&mut self.tray.lock().unwrap());
                if base_restored { self.fallback_events.fetch_add(1, Ordering::SeqCst); }
            }).await
        }
    }
    include!("../src/windows/tun_status.rs");
    include!("../src/windows/tun_operation.rs");
}
use inner::{NetworkController, SwitchStatus};

#[tokio::test]
async fn clean_session_reports_no_ownership_or_pending_recovery() {
    let c = NetworkController::fixture(false, false);
    assert!(!c.has_owned_tun_session());
    c.recover_failed_core().await.unwrap();
    assert!(!c.tun_poll_cleanup_pending().await.unwrap());
}

#[tokio::test]
async fn tun_poll_cleanup_pending_tracks_real_recovery_report_until_complete() {
    let c = NetworkController::fixture(false, true);
    c.core_state.elevated.store(false, Ordering::SeqCst);
    inner::set_service_report(Some(RecoveryReport {
        cleanup_complete: false,
        cleanup_pending: true,
        restored: 1,
        conflicts: 0,
        pending: 2,
        safe_code: "RECOVERY_PENDING".into(),
    }));
    assert!(c.tun_poll_cleanup_pending().await.unwrap());
    inner::set_service_report(Some(RecoveryReport {
        cleanup_complete: true,
        cleanup_pending: false,
        restored: 3,
        conflicts: 0,
        pending: 0,
        safe_code: String::new(),
    }));
    assert!(!c.tun_poll_cleanup_pending().await.unwrap());
    inner::set_service_report(None);
}

fn drive_to_pending<F: Future>(f: Pin<&mut F>) {
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        matches!(f.poll(&mut cx), Poll::Pending),
        "must stop at the actual pending barrier/operation mutex"
    );
}
async fn finishes<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(2), f)
        .await
        .expect("production path must finish without recursive operation lock")
}

#[tokio::test]
async fn monitor_does_not_revoke_a_committing_enable() {
    let c = NetworkController::fixture(false, false);
    let (tx, rx) = oneshot::channel();
    *c.commit_gate.lock().unwrap() = Some(rx);
    let mut user = Box::pin(c.tun_set(true));
    drive_to_pending(user.as_mut());
    assert!(c.operation.try_lock().is_err());
    assert!(c.desired_tun.load(Ordering::SeqCst));
    assert!(!c.active.load(Ordering::SeqCst));
    let mut monitor = Box::pin(c.run_monitor_once());
    drive_to_pending(monitor.as_mut());
    let reads_before_commit = c.core_state.status_reads.load(Ordering::SeqCst);
    tx.send(()).unwrap();
    assert!(finishes(user).await.unwrap().enabled);
    finishes(monitor).await;
    assert_eq!(c.disables.load(Ordering::SeqCst), 0);
    assert_eq!(reads_before_commit, 0);
    assert!(c.desired_tun.load(Ordering::SeqCst) && c.active.load(Ordering::SeqCst));
}

#[tokio::test]
async fn waiting_monitor_rechecks_desired_after_user_disable() {
    let c = NetworkController::fixture(true, true);
    let (tx, rx) = oneshot::channel();
    *c.settled_gate.lock().unwrap() = Some(rx);
    let mut user = Box::pin(c.tun_set(false));
    drive_to_pending(user.as_mut());
    assert!(c.operation.try_lock().is_err());
    assert!(c.desired_tun.load(Ordering::SeqCst));
    let mut monitor = Box::pin(c.run_monitor_once());
    drive_to_pending(monitor.as_mut());
    tx.send(()).unwrap();
    assert!(!finishes(user).await.unwrap().enabled);
    finishes(monitor).await;
    assert_eq!(c.enables.load(Ordering::SeqCst), 0);
    assert_eq!(c.core_state.status_reads.load(Ordering::SeqCst), 0);
    assert!(!c.desired_tun.load(Ordering::SeqCst));
}

#[tokio::test]
async fn active_failure_triggers_owned_cleanup_and_base_proxy_fallback() {
    let c = NetworkController::fixture(true, true);
    *c.core_state.tun_state.lock().unwrap() = "error";
    let err = finishes(c.run_monitor_once())
        .await
        .expect("error state must report failure");
    assert_eq!(err.code, "TUN_OPERATION_FAILED");
    assert_eq!(c.disables.load(Ordering::SeqCst), 1);
    assert!(!c.desired_tun.load(Ordering::SeqCst));
    assert!(c.tun_safety_stop.load(Ordering::SeqCst));
    assert!(c.tun_fallback_ready.load(Ordering::SeqCst));
    assert_eq!(tray_tun(&c).action, Some(tray_controls::Action::Tun { enabled: true }));
    assert_eq!(tray_tun(&c).checked, Some(false));
}

#[tokio::test]
async fn unavailable_owned_service_clears_intent_on_recovery_pending() {
    let c = NetworkController::fixture(false, false);
    *c.enable_error.lock().unwrap() = Some("RECOVERY_PENDING");
    let e = finishes(c.tun_set(true)).await.unwrap_err();
    assert_eq!(e.code, "RECOVERY_PENDING");
    assert!(!c.desired_tun.load(Ordering::SeqCst));
}

#[tokio::test]
async fn unknown_mutation_gate_does_not_issue_competing_egress_writes() {
    let c = NetworkController::fixture(true, true);
    c.unsettled.store(true, Ordering::SeqCst);
    assert_eq!(
        finishes(c.tun_set(false)).await.unwrap_err().code,
        "CORE_MUTATION_UNCERTAIN"
    );
    assert_eq!(
        c.enables.load(Ordering::SeqCst) + c.disables.load(Ordering::SeqCst),
        0
    );
    assert!(c.desired_tun.load(Ordering::SeqCst) && c.active.load(Ordering::SeqCst));
    let c = NetworkController::fixture(false, false);
    c.unsettled.store(true, Ordering::SeqCst);
    assert_eq!(
        finishes(c.tun_set(true)).await.unwrap_err().code,
        "CORE_MUTATION_UNCERTAIN"
    );
    assert!(!c.desired_tun.load(Ordering::SeqCst));
    assert_eq!(
        c.enables.load(Ordering::SeqCst) + c.disables.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn on_or_unreadable_status_never_triggers_monitor_mutation() {
    let c = NetworkController::fixture(true, true);
    finishes(c.run_monitor_once()).await;
    assert_eq!(
        c.enables.load(Ordering::SeqCst) + c.disables.load(Ordering::SeqCst),
        0
    );
    let c = NetworkController::fixture(true, false);
    c.core_state.status_error.store(true, Ordering::SeqCst);
    finishes(c.run_monitor_once()).await;
    assert_eq!(
        c.enables.load(Ordering::SeqCst) + c.disables.load(Ordering::SeqCst),
        0
    );
    assert!(c.desired_tun.load(Ordering::SeqCst));
}

#[tokio::test]
async fn waiting_network_keeps_desired_intent_recovers_on_monitor_and_allows_cancel() {
    let c = NetworkController::fixture(false, false);
    *c.enable_error.lock().unwrap() = Some("WAITING_NETWORK");
    let status = finishes(c.tun_set(true))
        .await
        .expect("pure WAITING_NETWORK must be accepted as waiting intent");
    assert!(!status.enabled);
    assert!(c.desired_tun.load(Ordering::SeqCst));
    assert!(!c.tun_safety_stop.load(Ordering::SeqCst));
    assert!(c.tun_error.lock().unwrap().is_none());
    assert!(!c.tun_engaged.load(Ordering::SeqCst));
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert!(c.desired_tun.load(Ordering::SeqCst));
    assert!(!c.tun_safety_stop.load(Ordering::SeqCst));
    *c.enable_error.lock().unwrap() = None;
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert!(
        c.desired_tun.load(Ordering::SeqCst)
            && c.active.load(Ordering::SeqCst)
            && c.tun_engaged.load(Ordering::SeqCst)
    );
    let c2 = NetworkController::fixture(false, false);
    *c2.enable_error.lock().unwrap() = Some("WAITING_NETWORK");
    finishes(c2.tun_set(true)).await.unwrap();
    assert!(c2.desired_tun.load(Ordering::SeqCst));
    *c2.enable_error.lock().unwrap() = None;
    finishes(c2.tun_set(false)).await.unwrap();
    assert!(!c2.desired_tun.load(Ordering::SeqCst));
    assert!(finishes(c2.run_monitor_once()).await.is_none());
    assert!(!c2.active.load(Ordering::SeqCst));
}

fn tray_tun(c: &NetworkController) -> tray_controls::Node {
    c.tray.lock().unwrap().nodes().into_iter().find(|n| n.id == "k3-tun").unwrap()
}

async fn pending_headless_off() -> NetworkController {
    use tray_controls::{Action, Snapshot, TunPhase};
    let c = NetworkController::fixture(true, true);
    c.tray.lock().unwrap().sync(Snapshot { ready: true, tun_ready: true, ..Snapshot::default() });
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert_eq!(tray_tun(&c).checked, Some(true));
    let (token, action) = {
        let mut tray = c.tray.lock().unwrap();
        assert!(!tray.listener_ready);
        let revision = tray.revision().to_string();
        tray.select_headless(&revision, "k3-tun").unwrap().unwrap()
    };
    assert_eq!(action, Action::Tun { enabled: false });
    c.core_state.cleanup_pending.store(true, Ordering::SeqCst);
    let accepted = finishes(c.tun_set(false)).await.unwrap();
    assert!(!accepted.tun.intent && !accepted.tun.enabled);
    assert_eq!(accepted.tun.tray_status().phase, Some(TunPhase::CleanupPending));
    assert_eq!(accepted.tun.tun_toggle_target().unwrap_err().code, "RECOVERY_PENDING");
    {
        let mut tray = c.tray.lock().unwrap();
        tray.set_tun_status(c.tun_snapshot().tray_status());
        tray.finish_headless(&token);
    }
    assert!(!tray_tun(&c).enabled);
    assert_eq!(tray_tun(&c).checked, Some(false));
    c
}

#[tokio::test]
async fn headless_cleanup_stays_fenced_until_withdrawn_then_unlocks_without_a_webview() {
    let c = pending_headless_off().await;
    let revision = c.tray.lock().unwrap().revision();
    for unreadable in [true, false] {
        c.core_state.status_error.store(unreadable, Ordering::SeqCst);
        assert!(finishes(c.run_monitor_once()).await.is_none());
        assert!(!tray_tun(&c).enabled);
        assert_eq!(revision, c.tray.lock().unwrap().revision());
    }
    *c.core_state.tun_state.lock().unwrap() = "off";
    c.core_state.cleanup_pending.store(false, Ordering::SeqCst);
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert!(!tray_tun(&c).enabled); // off alone is not cleanup_complete
    c.core_state.cleanup_complete.store(true, Ordering::SeqCst);
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert!(c.tun_fallback_ready.load(Ordering::SeqCst));
    assert!(!c.tun_engaged.load(Ordering::SeqCst));
    assert_eq!(c.tun_snapshot().state, "off");
    let node = tray_tun(&c);
    assert!(node.enabled);
    assert_eq!(node.checked, Some(false));
    assert_eq!(node.title, "TUN");
    let mut tray = c.tray.lock().unwrap();
    assert_eq!(tray.select_headless(&revision.to_string(), "k3-tun").unwrap_err().code, "TRAY_MENU_STALE");
    let current = tray.revision().to_string();
    assert_eq!(tray.select_headless(&current, "k3-tun").unwrap().unwrap().1,
        tray_controls::Action::Tun { enabled: true });
}

#[tokio::test]
async fn retained_cleanup_error_is_retryable_reports_once_and_keeps_ownership() {
    let c = pending_headless_off().await;
    *c.core_state.tun_state.lock().unwrap() = "error";
    assert_eq!(finishes(c.run_monitor_once()).await.unwrap().code, "TUN_OPERATION_FAILED");
    assert!(c.tun_engaged.load(Ordering::SeqCst));
    assert!(!c.tun_fallback_ready.load(Ordering::SeqCst));
    let node = tray_tun(&c);
    assert!(node.enabled);
    assert_eq!(node.title, "TUN 异常");
    assert_eq!(node.checked, Some(false));
    assert_eq!(node.action, Some(tray_controls::Action::Tun { enabled: true }));
    assert!(c.tun_snapshot().tun_toggle_target().unwrap());
    let revision = c.tray.lock().unwrap().revision();
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert_eq!(c.tray.lock().unwrap().revision(), revision);
    assert_eq!(c.disables.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn proxy_turned_off_during_cleanup_is_not_turned_back_on() {
    let c = pending_headless_off().await;
    c.cancel_base_recovery();
    *c.core_state.tun_state.lock().unwrap() = "off";
    c.core_state.cleanup_pending.store(false, Ordering::SeqCst);
    c.core_state.cleanup_complete.store(true, Ordering::SeqCst);
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert!(!c.tun_engaged.load(Ordering::SeqCst));
    assert!(!c.tun_fallback_ready.load(Ordering::SeqCst)); // no proxy fallback ran
    assert_eq!(c.tun_snapshot().state, "off");
    // The choice holds through repeated cleanup; a new TUN session drops it.
    assert!(c.proxy_declined.load(Ordering::SeqCst));
    finishes(c.tun_set(true)).await.unwrap();
    assert!(!c.proxy_declined.load(Ordering::SeqCst));
}

#[tokio::test]
async fn failed_proxy_fallback_after_withdrawal_does_not_latch_cleanup() {
    let c = pending_headless_off().await;
    *c.core_state.tun_state.lock().unwrap() = "off";
    c.core_state.cleanup_pending.store(false, Ordering::SeqCst);
    c.core_state.cleanup_complete.store(true, Ordering::SeqCst);
    c.unsettled.store(true, Ordering::SeqCst);
    assert_eq!(finishes(c.run_monitor_once()).await.unwrap().code, "CORE_MUTATION_UNCERTAIN");
    assert!(!c.tun_fallback_ready.load(Ordering::SeqCst));
    assert!(tray_tun(&c).enabled);
    assert_eq!(tray_tun(&c).title, "TUN 异常");
    assert!(!c.tun_snapshot().enabled);
}

#[tokio::test]
async fn waiting_retry_does_not_flash_starting_and_commit_refreshes_in_the_same_tick() {
    let c = NetworkController::fixture(false, false);
    *c.enable_error.lock().unwrap() = Some("WAITING_NETWORK");
    let waiting = finishes(c.tun_set(true)).await.unwrap().tun;
    assert!(!waiting.tun_toggle_target().unwrap());
    c.tray.lock().unwrap().set_tun_status(waiting.tray_status());
    let revision = c.tray.lock().unwrap().revision();
    let (tx, rx) = oneshot::channel();
    *c.commit_gate.lock().unwrap() = Some(rx);
    *c.enable_error.lock().unwrap() = None;
    let mut retry = Box::pin(c.run_monitor_once());
    drive_to_pending(retry.as_mut());
    assert!(c.operation.try_lock().is_err());
    let fast = c.tun_snapshot();
    assert!(fast.intent && !fast.enabled);
    assert_eq!(fast.state, "waiting_network");
    assert_eq!(revision, c.tray.lock().unwrap().revision());
    tx.send(()).unwrap();
    assert!(finishes(retry).await.is_none());
    assert!(c.tun_snapshot().enabled);
    assert_eq!(tray_tun(&c).checked, Some(true));
    assert_eq!(tray_tun(&c).action, Some(tray_controls::Action::Tun { enabled: false }));
    assert_eq!(c.core_state.status_reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fast_reads_require_recent_evidence_and_failed_observations_replace_on() {
    let c = NetworkController::fixture(true, true);
    assert!(!c.tun_snapshot().enabled); // engaged + commit flag alone is not evidence
    assert!(finishes(c.run_monitor_once()).await.is_none());
    let revision = c.tray.lock().unwrap().revision();
    {
        let _busy = c.operation.lock().await;
        for _ in 0..4 {
            let fast = c.tun_snapshot();
            assert!(fast.enabled);
            assert!(!c.tray.lock().unwrap().set_tun_status(fast.tray_status()));
        }
        assert_eq!(revision, c.tray.lock().unwrap().revision());
        c.last_tun.lock().unwrap().as_mut().unwrap().0 -= Duration::from_secs(10);
        for _ in 0..2 {
            let stale = c.tun_snapshot();
            assert!(stale.intent && !stale.enabled);
            assert_eq!(stale.state, "recovering");
            c.tray.lock().unwrap().set_tun_status(stale.tray_status());
            assert_eq!(tray_tun(&c).checked, Some(false));
        }
        assert_eq!(revision + 1, c.tray.lock().unwrap().revision());
    }
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert!(c.tun_snapshot().enabled);
    assert_eq!(tray_tun(&c).checked, Some(true));
    c.core_state.status_error.store(true, Ordering::SeqCst);
    assert!(finishes(c.run_monitor_once()).await.is_none());
    assert!(!c.tun_snapshot().enabled);
    assert_eq!(tray_tun(&c).checked, Some(false));
    c.core_state.status_error.store(false, Ordering::SeqCst);
    for state in ["waiting_network", "egress_bind_unsafe", "recovering", "on"] {
        *c.core_state.tun_state.lock().unwrap() = state;
        assert!(finishes(c.run_monitor_once()).await.is_none());
        let fast = c.tun_snapshot();
        assert_eq!(fast.state, state);
        assert_eq!(fast.enabled, state == "on");
        assert_eq!(tray_tun(&c).checked, Some(state == "on"));
        assert!(!fast.tun_toggle_target().unwrap());
    }
    c.core_state.elevated.store(false, Ordering::SeqCst);
    assert!(!c.tun_snapshot().enabled);
    assert_eq!(c.enables.load(Ordering::SeqCst) + c.disables.load(Ordering::SeqCst), 0);
}

#[test]
fn contradictory_and_transitional_observations_are_not_confirmed_takeover() {
    for native in [
        json!({"state":"on"}),
        json!({"state":"on","enabled":false}),
        json!({"state":"on","enabled":true,"cleanup_pending":true}),
        json!({"state":"on","enabled":true,"cleanup_complete":true}),
        json!({"state":"preparing","enabled":true}),
        json!({"state":"invalid","enabled":true}),
    ] {
        assert!(!inner::reported_tun(&native).tray_status().enabled);
    }
    let mut on = SwitchStatus::on();
    on.intent = false;
    assert!(on.tray_status().enabled);
    // A live tunnel is turned off even when its intent was lost, like the sidebar.
    assert!(!on.tun_toggle_target().unwrap());
    on.error = Some("PIPE_IO".into());
    assert!(!on.tray_status().enabled);
}

fn withdraw(c: &NetworkController) {
    *c.core_state.tun_state.lock().unwrap() = "off";
    c.core_state.cleanup_pending.store(false, Ordering::SeqCst);
    c.core_state.cleanup_complete.store(true, Ordering::SeqCst);
}

#[tokio::test]
async fn regression_async_base_recovers_on_next_healthy_tick() {
    let c = pending_headless_off().await;
    withdraw(&c);
    c.unsettled.store(true, Ordering::SeqCst);
    assert_eq!(c.run_monitor_once().await.unwrap().code, "CORE_MUTATION_UNCERTAIN");
    assert!(!c.tun_engaged.load(Ordering::SeqCst));
    c.unsettled.store(false, Ordering::SeqCst);
    assert!(c.run_monitor_once().await.is_none());
    assert!(c.tun_fallback_ready.load(Ordering::SeqCst));
    assert_eq!(c.tun_snapshot().state, "off");
}

#[tokio::test]
async fn regression_headless_fallback_updates_checked_proxy() {
    let c = pending_headless_off().await;
    withdraw(&c);
    assert!(c.run_monitor_once().await.is_none());
    assert!(c.tun_fallback_ready.load(Ordering::SeqCst));
    let store = user_store::Store::new(identity::workspace().unwrap()).unwrap();
    assert!(preferences::intent(&store).unwrap().system_proxy);
    assert!(c.run_monitor_once().await.is_none());
    assert_eq!(c.fallback_events.load(Ordering::SeqCst), 1);
    let tray = c.tray.lock().unwrap();
    assert!(!tray.listener_ready);
    let proxy = tray.nodes().into_iter().find(|n| n.id == "k3-proxy").unwrap();
    assert_eq!(proxy.checked, Some(true));
    assert_eq!(proxy.action, Some(tray_controls::Action::SystemProxy { enabled: false }));
}

// The Win32 event loop cannot run on Linux. Pin its wiring as well as testing
// snapshot expiry under operation contention above.
#[test]
fn regression_visible_menu_rechecks_tun_and_exit_refreshes_before_control() {
    let popup = include_str!("../src/tray_native.rs");
    let timer = popup.split_once("WM_TIMER =>").unwrap().1.split_once("KillTimer(hwnd, TIMER_DISMISS)").unwrap().1;
    assert!(timer.split_once("WM_DPICHANGED =>").unwrap().0.contains("refresh_tun_tray("),
            "visible timer does not resample expiring evidence");
    let desktop = include_str!("../src/desktop.rs");
    let exit = desktop.rsplit_once("if matches!(*life.borrow(), Life::Exited(_)) {").unwrap().1;
    assert!(exit.split_once("state.control.lock().await").unwrap().0.contains("refresh_tun_tray("));
}

#[cfg(all(unix, not(feature = "desktop")))]
pub use kat_host::{apply_policy, document, error, log_context, ownership, safe_log, watchdog_control};
#[cfg(all(unix, not(feature = "desktop")))]
use proxy_test::core_process;
#[cfg(all(unix, not(feature = "desktop")))]
#[path = "support/proxy_test.rs"]
mod proxy_test;

fn count_event(c: &NetworkController, event: &str) -> usize {
    c.core_state.trace.lock().unwrap().iter().filter(|e| **e == event).count()
}

#[tokio::test]
async fn sync_off_retries_without_latching_tun_or_losing_error_to_an_off_read() {
    let c = NetworkController::fixture(true, true);
    c.endpoint_error.store(true, Ordering::SeqCst);
    assert_eq!(c.tun_set(false).await.unwrap_err().code, "CORE_NOT_READY");
    assert!(!c.tun_engaged.load(Ordering::SeqCst));
    c.remember_tun(&SwitchStatus::off());
    c.last_tun.lock().unwrap().as_mut().unwrap().0 -= Duration::from_secs(10);
    assert_eq!(c.tun_snapshot().error.as_deref(), Some("CORE_NOT_READY"));
    c.endpoint_error.store(false, Ordering::SeqCst);
    for _ in 0..5 { assert!(c.run_monitor_once().await.is_none()); }
    assert_eq!(c.tun_snapshot().state, "off");
    assert_eq!(count_event(&c, "proxy_write"), 1);
    assert_eq!(c.fallback_events.load(Ordering::SeqCst), 1);
    assert!(c.tray.lock().unwrap().snapshot.system_proxy);
}

#[tokio::test]
async fn recovery_budget_and_external_ownership_survive_monitor_ticks() {
    let c = pending_headless_off().await;
    withdraw(&c);
    c.endpoint_error.store(true, Ordering::SeqCst);
    for _ in 0..10 { c.run_monitor_once().await; }
    assert_eq!(count_event(&c, "endpoint"), 4);
    c.endpoint_error.store(false, Ordering::SeqCst);
    c.run_monitor_once().await;
    assert_eq!(count_event(&c, "proxy_write"), 0);
    assert_eq!(c.tun_snapshot().error.as_deref(), Some("CORE_NOT_READY"));

    for change_during_retry in [false, true] {
        let c = pending_headless_off().await;
        withdraw(&c);
        if change_during_retry {
            c.unsettled.store(true, Ordering::SeqCst);
            c.run_monitor_once().await;
            c.unsettled.store(false, Ordering::SeqCst);
        }
        proxy::GENERATION.set(proxy::GENERATION.get() + 1);
        assert_eq!(c.run_monitor_once().await.unwrap().code, "PROXY_CONFLICT");
        proxy::GENERATION.set(proxy::GENERATION.get() - 1);
        for _ in 0..5 { assert!(c.run_monitor_once().await.is_none()); }
        assert_eq!(count_event(&c, "proxy_write"), 0);
        assert_eq!(c.fallback_events.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn quit_restart_new_tun_and_explicit_proxy_supersede_retries() {
    for new_tun in [false, true] {
        let c = pending_headless_off().await;
        withdraw(&c);
        c.unsettled.store(true, Ordering::SeqCst);
        c.run_monitor_once().await;
        c.unsettled.store(false, Ordering::SeqCst);
        for gate in [&c.lifecycle.quitting, &c.lifecycle.app_restarting, &c.lifecycle.restarting,
                     &c.lifecycle.installing, &c.quit_waiting] {
            gate.store(true, Ordering::SeqCst);
            assert!(c.run_monitor_once().await.is_none());
            gate.store(false, Ordering::SeqCst);
        }
        if new_tun {
            c.tun_set(true).await.unwrap();
        } else {
            let lock = c.operation.lock().await;
            let mut tick = Box::pin(c.run_monitor_once());
            drive_to_pending(tick.as_mut());
            c.cancel_base_recovery();
            drop(lock);
            finishes(tick).await;
        }
        for _ in 0..5 { c.run_monitor_once().await; }
        assert_eq!(count_event(&c, "proxy_write"), 0);
        assert!(c.base_recovery.lock().unwrap().is_none());
        assert_eq!(c.tun_snapshot().enabled, new_tun);
    }
}

#[tokio::test]
async fn visible_tray_projection_expires_and_rejects_exit_under_operation_lock() {
    let mut c = NetworkController::fixture(true, true);
    let (life, rx) = watch::channel(Life::Ready);
    c.core.as_mut().unwrap().life_rx = rx;
    for exited in [false, true] {
        c.run_monitor_once().await;
        assert_eq!(tray_tun(&c).checked, Some(true));
        let _busy = c.operation.lock().await;
        if exited {
            life.send_replace(Life::Exited(Error::new("CORE_STOPPED", "test exit")));
        } else {
            c.last_tun.lock().unwrap().as_mut().unwrap().0 -= Duration::from_secs(4);
        }
        let revision = c.tray.lock().unwrap().revision();
        assert!(c.project_tray(&mut c.tray.lock().unwrap()));
        assert!(!c.project_tray(&mut c.tray.lock().unwrap()));
        assert_eq!(c.tray.lock().unwrap().revision(), revision + 1);
        assert_eq!(tray_tun(&c).checked, Some(false));
    }
}

#[test]
fn unconfirmed_or_errored_on_is_not_success() {
    assert_eq!(SwitchStatus::off().confirm_proxy_enable().unwrap_err().code, "PROXY_READBACK");
    let mut on = SwitchStatus::on();
    on.confirm_proxy_enable().unwrap();
    on.error = Some("WATCHDOG_EXITED".into());
    assert_eq!(on.confirm_proxy_enable().unwrap_err().code, "WATCHDOG_EXITED");
}

#[tokio::test]
async fn review_active_tun_failure_rechecks_shutdown_after_wait() {
    let c = NetworkController::fixture(true, true);
    *c.core_state.tun_state.lock().unwrap() = "error";
    let (tx, rx) = oneshot::channel();
    *c.settled_gate.lock().unwrap() = Some(rx);
    let mut tick = Box::pin(c.run_monitor_once());
    drive_to_pending(tick.as_mut());
    c.lifecycle.quitting.store(true, Ordering::SeqCst);
    tx.send(()).unwrap();
    finishes(tick).await;
    assert_eq!(count_event(&c, "proxy_write"), 0);
    assert!(!c.tun_fallback_ready.load(Ordering::SeqCst));
}

#[tokio::test]
async fn review_active_tun_failure_restart_during_readback_does_not_save() {
    let c = NetworkController::fixture(true, true);
    *c.core_state.tun_state.lock().unwrap() = "error";
    let (tx, rx) = oneshot::channel();
    *c.write_gate.lock().unwrap() = Some(rx);
    let mut tick = Box::pin(c.run_monitor_once());
    drive_to_pending(tick.as_mut());
    c.lifecycle.begin_restart_app().unwrap();
    tx.send(()).unwrap();
    finishes(tick).await;
    assert_eq!(count_event(&c, "proxy_write"), 1);
    let store = user_store::Store::new(identity::workspace().unwrap()).unwrap();
    assert!(!preferences::intent(&store).unwrap().system_proxy);
    assert!(!c.tun_fallback_ready.load(Ordering::SeqCst));
}

#[tokio::test]
async fn review_busy_before_proxy_write_is_retryable_but_bounded() {
    for transient in [true, false] {
        let c = pending_headless_off().await;
        withdraw(&c);
        c.busy.store(true, Ordering::SeqCst);
        assert_eq!(c.run_monitor_once().await.unwrap().code, "CORE_BUSY");
        if transient { c.busy.store(false, Ordering::SeqCst); }
        for _ in 0..10 { c.run_monitor_once().await; }
        assert_eq!(count_event(&c, "proxy_write"), usize::from(transient));
        if !transient { assert_eq!(count_event(&c, "endpoint"), 4); }
    }
}

#[cfg(all(unix, not(feature = "desktop")))]
#[path = "support/proxy_commit_test.rs"]
mod proxy_commit_test;

#[tokio::test]
async fn review_shutdown_busy_is_not_a_retryable_capacity_error() {
    let c = pending_headless_off().await;
    withdraw(&c);
    let (tx, rx) = oneshot::channel();
    *c.settled_gate.lock().unwrap() = Some(rx);
    let mut tick = Box::pin(c.run_monitor_once());
    drive_to_pending(tick.as_mut());
    c.lifecycle.restarting.store(true, Ordering::SeqCst);
    tx.send(()).unwrap();
    assert_eq!(finishes(tick).await.unwrap().code, "CORE_BUSY");
    c.lifecycle.restarting.store(false, Ordering::SeqCst);
    for _ in 0..5 { c.run_monitor_once().await; }
    assert_eq!(count_event(&c, "proxy_write"), 0);
}
