//! Exercise the real proxy_set/status_unlocked chain on Unix with a loopback
//! entry, an exited child, and in-memory WinINet. No system proxy is touched.
#![allow(dead_code)]
use super::{identity, Life, Result, Value, Duration, json, watch};
use network::{NetworkController, NetworkStatus, ServiceStatus, SwitchStatus};

use std::cell::Cell;
use std::sync::atomic::Ordering::SeqCst;
thread_local! {
    static ELEVATED: Cell<bool> = const { Cell::new(false) };
    static EXITED: Cell<bool> = const { Cell::new(false) };
    static RUNNING: Cell<bool> = const { Cell::new(true) };
    static FAILURE: Cell<&'static str> = const { Cell::new("") };
    static LIVE_WATCHDOG: Cell<bool> = const { Cell::new(false) };
    static STARTS: Cell<u32> = const { Cell::new(0) };
}
pub(super) mod core_process {
    use super::*;
    pub struct CoreProcess(pub u16);
    impl CoreProcess {
        pub fn elevated(&self) -> bool { self.0 == 0 || ELEVATED.get() }
        pub fn update_pending(&self) -> bool { false }
        pub fn life(&self) -> watch::Receiver<Life> {
            watch::channel(if EXITED.get() {
                Life::Exited(crate::Error::new("CORE_EXITED", "injected"))
            } else { Life::Ready }).1
        }
        pub fn pid(&self) -> u32 { 1 }
        pub fn invalidate_update_transport(&self) {}
        pub async fn ensure_mutation_settled(&self) -> Result<()> { Ok(()) }
        pub async fn shutdown(&self) { unreachable!() }
        pub fn snapshot(&self) -> &Self { self }
        pub async fn terminate(&self, _: Duration) -> Result<()> { unreachable!() }
        pub async fn restart_process(&self, _: Duration) -> Result<()> {
            EXITED.set(false);
            ELEVATED.set(false);
            RUNNING.set(false);
            Ok(())
        }
        pub async fn prepare_update_shutdown(&self, _: Duration) -> Result<()> { unreachable!() }
        pub async fn hello(&self) -> Result<()> { Ok(()) }
        pub async fn request(&self, method: &str, _: Value, _: Duration) -> Result<Value> {
            if method == "network.tun.status" {
                return Ok(service_client::native());
            }
            if method == "core.start" {
                RUNNING.set(true);
                STARTS.set(STARTS.get()+1);
                return Ok(Value::Null);
            }
            assert_eq!(method, "status");
            if !RUNNING.get() { return Ok(json!({"runtime":{"state":"stopped"}})); }
            let entry = json!({"host":"127.0.0.1","ready":true,"port":self.0});
            Ok(json!({"runtime":{"state":"running"},"local":{"http":entry,"socks":entry}}))
        }
    }
}
mod proxy {
    use super::*;
    pub use crate::proxy_commit_test::{enable, enabled};
    pub(super) use crate::proxy_commit_test::observe;
    thread_local! { pub static STUCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    pub fn restore() -> Result<()> {
        if STUCK.get() { return Err(crate::error::Error::new("PROXY_SET", "cannot undo")); }
        crate::proxy_commit_test::restore()
    }
    pub(super) use crate::proxy_commit_test::{
        fallback_guard, restored_guard, enable_guarded, enable_explicit, FallbackGuard,
        handover_intent, resume_handover, journal_path, poll_enabled,
    };
    pub fn bootstrap_endpoint() -> Result<crate::error::bootstrap_proxy::Endpoint> { unreachable!() }
}
mod watchdog {
    use super::*;
    pub fn spawn(_: u32) -> Result<std::process::Child> {
        if LIVE_WATCHDOG.get() {
            return Ok(std::process::Command::new("cat").stdin(std::process::Stdio::piped()).spawn().unwrap());
        }
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        Ok(child)
    }
}
mod security { pub fn require_installed() -> super::Result<()> { Ok(()) } }
mod scm { pub fn query() -> super::Result<(bool,bool,u32)> { Ok((true,true,1)) } }
mod service_client {
    use super::*;
    use crate::{Detail, Error, Phase, ServiceRequest, Stage};
    use network::{BaseRecovery, reported_tun};
    use std::sync::atomic::Ordering;
    thread_local! {
        pub static READ_BUSY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub static PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    pub fn native() -> Value {
        if ACTIVE.get() && FAILURE.get() == "active_error" {
            return json!({"enabled":false,"state":"error","cleanup_complete":false});
        }
        json!({"enabled": ACTIVE.get(), "state": if ACTIVE.get() {"on"} else {"off"},
               "cleanup_complete": !ACTIVE.get() && !PENDING.get(), "cleanup_pending": PENDING.get()})
    }
    async fn call(_: ServiceRequest) -> Result<Value> { unreachable!() }
    pub async fn status(_: Option<String>, _: &NetworkController) -> Result<(SwitchStatus, ServiceStatus)> {
        if READ_BUSY.get() { return Err(Error::new("CORE_BUSY", "test post-write failure")); }
        Ok((reported_tun(&native()), ServiceStatus { installed:true, running:true, state:"running".into() }))
    }
    impl NetworkController {
        fn tun_failure(&self, _: Phase, _: &Error, _: Stage) {}
        pub(super) async fn tun_disable_unlocked(&self) -> Result<()> {
            self.desired_tun.store(false, Ordering::SeqCst);
            ACTIVE.set(false);
            self.tun_engaged.store(PENDING.get(), Ordering::SeqCst);
            if PENDING.get() { return Err(Error::new("RECOVERY_PENDING", "test withdrawal")); }
            Ok(())
        }
        async fn tun_enable_unlocked(&self) -> Result<()> {
            if FAILURE.get() == "rebind" {
                let intent = crate::proxy_commit_test::handover_intent()?.unwrap();
                external_proxy();
                let error = self.recover_handover_proxy_unlocked(Some(&intent)).await.unwrap_err();
                assert_eq!(error.code, "PROXY_CONFLICT");
                *self.proxy_error.lock().unwrap() = Some(error.code);
                return Err(Error::new("HANDOVER_PROXY_RECOVERY_PENDING", "injected"));
            }
            if FAILURE.get() == "cancel_external" { external_proxy(); }
            if FAILURE.get() == "quit" { self.lifecycle.begin_quit(); }
            if !FAILURE.get().is_empty() {
                return Err(Error::new("TUN_WAITING_AUTHORIZATION", "injected"));
            }
            ELEVATED.set(true);
            ACTIVE.set(true);
            self.tun_engaged.store(true, Ordering::SeqCst);
            self.confirm_tun_commit(&native());
            Ok(())
        }
        pub(super) async fn tun_recover_owned_unlocked(&self) -> Result<()> { self.tun_disable_unlocked().await }
        pub async fn tick(&self) -> bool {
            let published = std::sync::atomic::AtomicBool::new(false);
            self.monitor_once(&|_| published.store(true, Ordering::SeqCst)).await;
            published.load(Ordering::SeqCst)
        }
    }
    include!("../../src/windows/tun_operation.rs");
}
#[path = "../../src/windows/network.rs"]
mod network;

#[tokio::test]
async fn regression_watchdog_exit_is_not_proxy_enable_success() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let core = core_process::CoreProcess(listener.local_addr().unwrap().port());
    let c = NetworkController::new(identity::workspace().unwrap(), Some(core)).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read(&mut [0; 128]).await.unwrap();
        stream.write_all(b"HTTP/1.1").await.unwrap();
    });
    let result = c.proxy_set(true).await;
    server.await.unwrap();
    assert!(!proxy::enabled().unwrap());
    assert_eq!(c.proxy_error.lock().unwrap().as_deref(), Some("WATCHDOG_EXITED"));
    assert_eq!(result.unwrap_err().code, "WATCHDOG_EXITED");
    assert_eq!(c.proxy_snapshot(), Some(false));
}

#[tokio::test]
async fn real_proxy_off_cleanup_and_restart_cancel_even_after_tun_withdrawal() {
    use std::sync::atomic::Ordering::SeqCst;
    for scenario in 0..3 {
        let c = NetworkController::new(identity::workspace().unwrap(), None).unwrap();
        *c.base_recovery.lock().unwrap() = Some(network::BaseRecovery {
            guard: proxy::fallback_guard(), remaining: 2, error: Some("CORE_TIMEOUT".into()),
        });
        assert_eq!(c.status().await.unwrap().tun.error.as_deref(), Some("CORE_TIMEOUT"));
        match scenario {
            0 => { assert!(!c.proxy_set(false).await.unwrap().system_proxy.enabled); }
            1 => crate::lifecycle::QuitOps::cleanup(&c).await.unwrap(),
            _ => crate::lifecycle::RestartOps::cleanup_for_restart(&c).await.unwrap(),
        }
        assert!(c.proxy_declined.load(SeqCst));
        assert!(c.base_recovery.lock().unwrap().is_none());
        assert_eq!(c.tun_snapshot().state, "off");
        assert_eq!(c.proxy_snapshot(), Some(false));
    }
}

#[tokio::test]
async fn review_failed_app_restart_then_tun_monitor_still_publishes() {
    use std::sync::atomic::Ordering::SeqCst;
    let c = NetworkController::new(identity::workspace().unwrap(), Some(core_process::CoreProcess(0))).unwrap();
    assert!(c.tun_set(true).await.unwrap().tun.enabled);
    c.lifecycle.begin_restart_app().unwrap();
    service_client::PENDING.set(true);
    let error = crate::lifecycle::prepare_app_restart(&c).await.unwrap_err();
    assert_eq!(error.code, "RECOVERY_PENDING");
    c.lifecycle.app_restarting.store(false, SeqCst); // desktop error branch
    service_client::PENDING.set(false);
    assert!(c.tun_set(true).await.unwrap().tun.enabled);
    assert!(c.tick().await, "waiting={} prevented post-restart monitoring", c.quit_waiting.load(SeqCst));
    assert!(!c.quit_waiting.load(SeqCst));
    assert!(c.tun_snapshot().enabled);
}

#[tokio::test]
async fn review_stuck_proxy_is_still_checked_and_target_is_off() {
    let c = NetworkController::new(identity::workspace().unwrap(), None).unwrap();
    proxy::enable(8080, None).unwrap();
    proxy::STUCK.set(true);
    assert_eq!(c.proxy_set(false).await.unwrap_err().code, "PROXY_SET");
    assert!(proxy::enabled().unwrap());
    assert_eq!(c.proxy_snapshot(), Some(true));
    let observed = c.status().await.unwrap().system_proxy;
    assert!(observed.enabled && observed.error.is_some());
    assert!(observed.confirm_proxy_enable().is_err());
    let mut tray = crate::tray_controls::MenuState::default();
    c.project_tray(&mut tray);
    let node = tray.nodes().into_iter().find(|n| n.id == "k3-proxy").unwrap();
    assert_eq!(node.checked, Some(true));
    assert_eq!(node.action, Some(crate::tray_controls::Action::SystemProxy { enabled:false }));
    proxy::STUCK.set(false);
    assert!(!c.proxy_set(false).await.unwrap().system_proxy.enabled);
    assert_eq!(c.proxy_snapshot(), Some(false));
}

#[tokio::test]
async fn review_no_snapshot_endpoint_race_and_post_write_busy_never_replay() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for veto in [true, false] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let core = core_process::CoreProcess(listener.local_addr().unwrap().port());
        let c = NetworkController::new(identity::workspace().unwrap(), Some(core)).unwrap();
        *c.base_recovery.lock().unwrap() = Some(network::BaseRecovery {
            guard: proxy::fallback_guard(), remaining: 3, error: None,
        });
        service_client::READ_BUSY.set(!veto);
        let endpoint = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read(&mut [0; 128]).await.unwrap();
            if veto { c.lifecycle.begin_restart_app().unwrap(); }
            stream.write_all(b"HTTP/1.1").await.unwrap();
        };
        let _operation = c.operation.lock().await;
        let (result, ()) = tokio::join!(c.proxy_set_unlocked(true, None, true), endpoint);
        assert_eq!(result.unwrap_err().code, "CORE_BUSY");
        assert_eq!(proxy::enabled().unwrap(), !veto);
        assert_eq!(c.base_recovery.lock().unwrap().as_ref().unwrap().remaining, 0);
    }
}

#[tokio::test]
async fn drift_bypass_only_keeps_close_action_without_confirming_enable() {
    use crate::proxy_commit_test::{RACE, STATE};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    RACE.set("single");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let core = core_process::CoreProcess(listener.local_addr().unwrap().port());
    let c = NetworkController::new(identity::workspace().unwrap(), Some(core)).unwrap();
    let mut expected = STATE.with_borrow(|s| s[0].clone());
    proxy::enable(8080, None).unwrap();
    c.status().await.unwrap().system_proxy.confirm_proxy_enable().unwrap();
    expected.bypass = "*.external".into();
    STATE.with_borrow_mut(|s| s[0].bypass = expected.bypass.clone());
    assert_eq!(proxy::enable(8080, None).unwrap_err().code, "PROXY_CONFLICT");
    c.recheck_proxy();
    assert_eq!(c.proxy_snapshot(), Some(true));
    let full = c.status().await.unwrap().system_proxy;
    let fast = {
        let _busy = c.operation.lock().await;
        c.status().await.unwrap().system_proxy
    };
    for status in [full, fast] {
        assert!(status.enabled, "hotkey must issue OFF");
        assert_eq!(status.state, "error");
        assert_eq!(status.error.as_deref(), Some("PROXY_CONFLICT"));
        assert_eq!(status.confirm_proxy_enable().unwrap_err().code, "PROXY_CONFLICT");
    }
    let mut tray = crate::tray_controls::MenuState::default();
    c.project_tray(&mut tray);
    let node = tray.nodes().into_iter().find(|n| n.id == "k3-proxy").unwrap();
    assert_eq!(node.checked, Some(true));
    assert_eq!(node.action, Some(crate::tray_controls::Action::SystemProxy { enabled: false }));
    // Even a stale ON command must neither overwrite the edit nor lose the
    // close action when proxy_set_unlocked takes the conflict/recheck branch.
    let endpoint = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read(&mut [0; 128]).await.unwrap();
        stream.write_all(b"HTTP/1.1").await.unwrap();
    };
    let (result, ()) = tokio::join!(c.proxy_set(true), endpoint);
    assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
    assert_eq!(c.proxy_snapshot(), Some(true));
    let off = c.proxy_set(false).await.unwrap().system_proxy;
    assert!(!off.enabled && off.error.is_none());
    STATE.with_borrow(|s| assert_eq!(s[0], expected));
}

#[tokio::test]
async fn drift_one_exact_connection_does_not_confirm_all_connections() {
    use crate::proxy_commit_test::STATE;
    let c = NetworkController::new(identity::workspace().unwrap(), None).unwrap();
    proxy::enable(8080, None).unwrap();
    let installed = STATE.with_borrow(|s| s[0].clone());
    for foreign in [0,1] {
        STATE.with_borrow_mut(|s| {
            s[1-foreign] = installed.clone();
            s[foreign].server = "external:80".into();
        });
        let status = c.status().await.unwrap().system_proxy;
        assert!(status.enabled);
        assert_eq!(status.confirm_proxy_enable().unwrap_err().code, "PROXY_CONFLICT");
    }
}

#[tokio::test]
async fn drift_foreign_server_or_disabled_proxy_is_not_kat() {
    use crate::proxy_commit_test::{RACE, STATE};
    RACE.set("single");
    let c = NetworkController::new(identity::workspace().unwrap(), None).unwrap();
    proxy::enable(8080, None).unwrap();
    STATE.with_borrow_mut(|s| { s[0].flags=1; s[0].flags_ui=1; });
    assert!(!c.status().await.unwrap().system_proxy.enabled);
    STATE.with_borrow_mut(|s| {
        s[0].flags=3; s[0].flags_ui=3;
        s[0].server="external:80".into();
    });
    assert!(!c.status().await.unwrap().system_proxy.enabled);
    assert_eq!(c.proxy_snapshot(), Some(false));
}

#[tokio::test]
async fn drift_unreadable_default_does_not_hide_kat_on_vpn() {
    use crate::proxy_commit_test::RACE;
    let c = NetworkController::new(identity::workspace().unwrap(), None).unwrap();
    proxy::enable(8080, None).unwrap();
    RACE.set("default_unreadable");
    let status = c.status().await.unwrap().system_proxy;
    assert!(status.enabled);
    assert_eq!(c.proxy_snapshot(), Some(true));
    assert_eq!(status.confirm_proxy_enable().unwrap_err().code, "PROXY_QUERY");
}

async fn fixture() -> NetworkController {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    crate::proxy_commit_test::RACE.set("single");
    LIVE_WATCHDOG.set(true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let core = core_process::CoreProcess(listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0;128];
            stream.read(&mut buf).await.unwrap();
            let response: &[u8] = if buf[0] == 5 { &[5,0] } else { b"HTTP/1.1" };
            stream.write_all(response).await.unwrap();
        }
    });
    NetworkController::new(identity::workspace().unwrap(), Some(core)).unwrap()
}

fn retire(c: &NetworkController) {
    if let Some(mut child) = c.watchdog.lock().unwrap().take() {
        drop(child.stdin.take());
        child.wait().unwrap();
    }
}

fn assert_external_active() {
    crate::proxy_commit_test::STATE.with_borrow(|s| {
        assert_eq!(s[0].server, "external:80");
        assert_eq!((s[0].flags, s[0].flags_ui), (3, 3));
    });
}

fn external_proxy() {
    crate::proxy_commit_test::STATE.with_borrow_mut(|s| {
        s[0].flags = 3;
        s[0].flags_ui = 3;
        s[0].server = "external:80".into();
    });
}

#[tokio::test]
async fn external_off_allows_explicit_reactivation_only() {
    let c = fixture().await;
    assert!(c.proxy_set(true).await.unwrap().system_proxy.enabled);
    crate::proxy_commit_test::STATE.with_borrow_mut(|s| { s[0].flags = 1; s[0].flags_ui = 1; });
    assert!(!c.status().await.unwrap().system_proxy.enabled);
    assert_eq!(c.proxy_set_unlocked(true, None, true).await.unwrap_err().code, "PROXY_CONFLICT");
    let result = c.proxy_set(true).await;
    retire(&c);
    assert!(result.unwrap().system_proxy.enabled);
    assert!(!c.proxy_set(false).await.unwrap().system_proxy.enabled);
    assert!(!crate::proxy_commit_test::journal_path().unwrap().exists());
}

async fn crash(toggle: bool) {
    let c = fixture().await;
    assert!(c.tun_set(true).await.unwrap().tun.enabled);
    assert!(c.tun_set(false).await.unwrap().system_proxy.enabled);
    if toggle {
        c.proxy_set(false).await.unwrap();
        assert!(c.proxy_set(true).await.unwrap().system_proxy.enabled);
    }
    assert!(c.has_owned_tun_session() && ELEVATED.get());
    EXITED.set(true);
    let result = c.recover_failed_core().await;
    retire(&c);
    result.unwrap();
    assert_eq!(STARTS.get(), 1);
    assert!(RUNNING.get() && proxy::enabled().unwrap());
}

#[tokio::test]
async fn crash_after_proxy_off_then_on() { crash(true).await }
#[tokio::test]
async fn control_crash_without_toggle() { crash(false).await }

async fn restart(flag: bool) {
    let c = fixture().await;
    let intent = crate::preferences::NetworkIntent { system_proxy:true, tun:true };
    let _reset = flag.then(|| c.lifecycle.begin_restart_kernel().unwrap());
    FAILURE.set("cancel");
    let error = crate::lifecycle::restart(&c, intent).await.unwrap_err();
    retire(&c);
    assert_eq!(error.code, "TUN_WAITING_AUTHORIZATION");
    assert!(RUNNING.get() && proxy::enabled().unwrap() && c.tun_fallback_ready.load(SeqCst));
}

#[tokio::test]
async fn kernel_restart_preserves_proxy_and_authorization_error() { restart(true).await }
#[tokio::test]
async fn control_restart_without_lifecycle_flag() { restart(false).await }

#[tokio::test]
async fn restart_does_not_bypass_concurrent_quit() {
    let c = fixture().await;
    let _reset = c.lifecycle.begin_restart_kernel().unwrap();
    FAILURE.set("quit");
    let intent = crate::preferences::NetworkIntent { system_proxy:true, tun:true };
    let error = crate::lifecycle::restart(&c, intent).await.unwrap_err();
    retire(&c);
    assert_eq!(error.code, "CORE_BUSY");
    assert!(!proxy::enabled().unwrap());
}

async fn external_during_elevation(failure: &'static str) {
    let c = fixture().await;
    if failure == "rebind" { c.proxy_set(true).await.unwrap(); }
    FAILURE.set(failure);
    let error = c.tun_set(true).await.unwrap_err();
    c.tick().await;
    retire(&c);
    assert_external_active();
    assert!(!crate::proxy_commit_test::journal_path().unwrap().exists());
    assert!(!c.tun_fallback_ready.load(SeqCst));
    assert!(matches!(error.code.as_str(), "PROXY_CONFLICT" | "HANDOVER_PROXY_RECOVERY_PENDING"));
}

#[tokio::test]
async fn failed_rebind_does_not_overwrite_external_proxy() { external_during_elevation("rebind").await }
#[tokio::test]
async fn cancelled_elevation_does_not_overwrite_external_proxy() { external_during_elevation("cancel_external").await }

#[tokio::test]
async fn crash_does_not_claim_externally_rewritten_proxy() {
    let c = fixture().await;
    c.tun_set(true).await.unwrap();
    c.tun_set(false).await.unwrap();
    external_proxy();
    EXITED.set(true);
    let result = c.recover_failed_core().await;
    retire(&c);
    assert_external_active();
    assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
}

#[tokio::test]
async fn explicit_off_survives_old_cleanup_and_crash() {
    let c = fixture().await;
    c.tun_set(true).await.unwrap();
    service_client::PENDING.set(true);
    c.tun_set(false).await.unwrap();
    c.proxy_set(false).await.unwrap();
    service_client::PENDING.set(false);
    c.tick().await;
    assert!(!proxy::enabled().unwrap());
    EXITED.set(true);
    c.recover_failed_core().await.unwrap();
    retire(&c);
    assert!(!proxy::enabled().unwrap());
    assert_eq!(STARTS.get(), 0);
}

#[tokio::test]
async fn restart_must_not_replace_external_edit() {
    let c = fixture().await;
    c.proxy_set(true).await.unwrap();
    external_proxy();
    let _reset = c.lifecycle.begin_restart_kernel().unwrap();
    let intent = crate::preferences::NetworkIntent { system_proxy:true, tun:false };
    let result = crate::lifecycle::restart(&c, intent).await;
    retire(&c);
    assert_external_active();
    assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
}

#[tokio::test]
async fn crash_after_watchdog_exit_does_not_adopt_foreign_proxy() {
    let c = fixture().await;
    c.tun_set(true).await.unwrap();
    c.tun_set(false).await.unwrap();
    EXITED.set(true);
    proxy::restore().unwrap(); // watcher wins the race to restore the original
    external_proxy();
    let result = c.recover_failed_core().await;
    retire(&c);
    assert_external_active();
    assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
}

#[tokio::test]
async fn successful_reon_during_pending_cleanup_does_not_replay_old_fallback() {
    let c = fixture().await;
    c.tun_set(true).await.unwrap();
    service_client::PENDING.set(true);
    c.tun_set(false).await.unwrap();
    c.proxy_set(false).await.unwrap();
    c.proxy_set(true).await.unwrap();
    service_client::PENDING.set(false);
    c.tick().await;
    retire(&c);
    assert!(!c.tun_fallback_ready.load(SeqCst));
    assert!(proxy::enabled().unwrap());
    assert!(c.base_recovery.lock().unwrap().is_none());
}

#[tokio::test]
async fn external_disable_before_retiring_monitor_is_not_permission_to_resume() {
    let c = fixture().await;
    c.proxy_set(true).await.unwrap();
    let intent = crate::proxy_commit_test::handover_intent().unwrap().unwrap();
    crate::proxy_commit_test::STATE.with_borrow_mut(|s| { s[0].flags = 1; s[0].flags_ui = 1; });
    let _operation = c.operation.lock().await;
    let result = c.recover_handover_proxy_unlocked(Some(&intent)).await;
    retire(&c);
    assert!(!proxy::enabled().unwrap());
    assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
}

#[tokio::test]
async fn replacement_rebind_with_no_external_change_can_resume() {
    let c = fixture().await;
    c.proxy_set(true).await.unwrap();
    let intent = crate::proxy_commit_test::handover_intent().unwrap().unwrap();
    let _operation = c.operation.lock().await;
    let result = c.recover_handover_proxy_unlocked(Some(&intent)).await;
    retire(&c);
    result.unwrap();
    assert!(proxy::enabled().unwrap());
}

async fn pending_crash(watchdog_first: bool, external: bool, prior_pac: bool) {
    let c = fixture().await;
    if prior_pac { external_pac(); }
    c.proxy_set(true).await.unwrap();
    c.tun_set(true).await.unwrap();
    service_client::PENDING.set(true);
    c.tun_set(false).await.unwrap();
    assert!(c.base_recovery.lock().unwrap().is_some() && c.tun_engaged.load(SeqCst));
    EXITED.set(true);
    if watchdog_first { proxy::restore().unwrap(); }
    if external { external_proxy(); }
    service_client::PENDING.set(false);
    let result = c.recover_failed_core().await;
    c.tick().await;
    retire(&c);
    if external {
        assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
        assert_external_active();
    } else {
        result.unwrap();
        assert!(proxy::enabled().unwrap() && c.tun_fallback_ready.load(SeqCst));
        assert!(c.base_recovery.lock().unwrap().is_none());
        if prior_pac { proxy::restore().unwrap(); assert_pac_active(); }
    }
}

#[tokio::test]
async fn pending_crash_rebases_owned_withdrawal() { pending_crash(false, false, false).await }
#[tokio::test]
async fn pending_crash_accepts_exact_watchdog_rollback_to_pac() { pending_crash(true, false, true).await }
#[tokio::test]
async fn pending_crash_refuses_changed_proxy() { pending_crash(false, true, false).await }
#[tokio::test]
async fn pending_crash_refuses_edits_after_watchdog() { pending_crash(true, true, true).await }

fn external_pac() {
    crate::proxy_commit_test::STATE.with_borrow_mut(|s| {
        s[0].flags = 5;
        s[0].flags_ui = 5;
        s[0].pac = "https://external/pac".into();
    });
}
fn assert_pac_active() {
    crate::proxy_commit_test::STATE.with_borrow(|s| {
        assert_eq!(s[0].pac, "https://external/pac");
        assert_eq!((s[0].flags, s[0].flags_ui), (5,5));
    });
}

async fn startup_with_foreign(pac: bool) {
    let c = fixture().await;
    if pac { external_pac(); } else { external_proxy(); }
    let intent = crate::preferences::NetworkIntent { system_proxy:true, tun:false };
    c.cleanup().await.unwrap();
    let result = crate::lifecycle::startup_base(&c, crate::preferences::startup_plan(intent)).await;
    retire(&c);
    if pac { assert_pac_active(); } else { assert_external_active(); }
    assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
    assert!(!crate::proxy_commit_test::journal_path().unwrap().exists());
    // A later explicit choice is allowed and restores the foreign settings on OFF.
    c.proxy_set(true).await.unwrap();
    c.proxy_set(false).await.unwrap();
    retire(&c);
    if pac { assert_pac_active(); } else { assert_external_active(); }
}
#[tokio::test]
async fn automatic_startup_refuses_foreign_manual() { startup_with_foreign(false).await }
#[tokio::test]
async fn automatic_startup_refuses_foreign_pac() { startup_with_foreign(true).await }

async fn active_failure_with_foreign(pac: bool) {
    let c = fixture().await;
    c.tun_set(true).await.unwrap();
    if pac { external_pac(); } else { external_proxy(); }
    FAILURE.set("active_error");
    c.tick().await;
    c.tick().await;
    retire(&c);
    if pac { assert_pac_active(); } else { assert_external_active(); }
    assert_eq!(c.base_error().as_deref(), Some("PROXY_CONFLICT"));
    assert!(!crate::proxy_commit_test::journal_path().unwrap().exists());
}
#[tokio::test]
async fn active_failure_refuses_foreign_manual() { active_failure_with_foreign(false).await }
#[tokio::test]
async fn active_failure_refuses_foreign_pac() { active_failure_with_foreign(true).await }

#[tokio::test]
async fn hidden_tray_refreshes_external_off_without_webview() {
    use crate::tray_controls::{MenuState, Action};
    let c = fixture().await;
    c.proxy_set(true).await.unwrap();
    let mut tray = MenuState::default();
    c.project_tray(&mut tray);
    let old = tray.reply().revision;
    crate::proxy_commit_test::STATE.with_borrow_mut(|s| { s[0].flags = 1; s[0].flags_ui = 1; });
    for blocked in ["locked", "default_unreadable"] {
        crate::proxy_commit_test::RACE.set(blocked);
        c.tick().await;
        assert_eq!(c.proxy_snapshot(), Some(true));
    }
    crate::proxy_commit_test::RACE.set("single");
    c.tick().await;
    c.project_tray(&mut tray);
    retire(&c);
    let proxy = tray.nodes().into_iter().find(|n| n.id == "k3-proxy").unwrap();
    assert_eq!(proxy.checked, Some(false));
    assert_eq!(proxy.action, Some(Action::SystemProxy { enabled: true }));
    assert_eq!(tray.select_headless(&old, "k3-proxy").unwrap_err().code, "TRAY_MENU_STALE");
}

#[tokio::test]
async fn automatic_startup_resumes_exact_owned_rollback_only() {
    crate::proxy_commit_test::RACE.set("single");
    external_pac();
    let initial = proxy::fallback_guard().unwrap();
    proxy::enable_explicit(8080, None, &initial).unwrap();
    let c = fixture().await; // constructor restores the previous journal
    assert_pac_active();
    let intent = crate::preferences::NetworkIntent { system_proxy:true, tun:false };
    c.cleanup().await.unwrap();
    let result = crate::lifecycle::startup_base(&c, crate::preferences::startup_plan(intent)).await;
    retire(&c);
    result.unwrap();
    assert!(proxy::enabled().unwrap());
    c.proxy_set(false).await.unwrap();
    assert_pac_active();
}

#[tokio::test]
async fn owned_crash_rebind_restores_prior_manual_settings_on_off() {
    let c = fixture().await;
    external_proxy();
    c.proxy_set(true).await.unwrap();
    c.tun_set(true).await.unwrap();
    EXITED.set(true);
    let result = c.recover_failed_core().await;
    retire(&c);
    result.unwrap();
    assert!(proxy::enabled().unwrap());
    c.proxy_set(false).await.unwrap();
    assert_external_active();
}

#[tokio::test]
async fn automatic_startup_rejects_edit_after_exact_rollback() {
    crate::proxy_commit_test::RACE.set("single");
    external_pac();
    let initial = proxy::fallback_guard().unwrap();
    proxy::enable_explicit(8080, None, &initial).unwrap();
    let c = fixture().await;
    assert_pac_active();
    external_proxy();
    let intent = crate::preferences::NetworkIntent { system_proxy:true, tun:false };
    let result = crate::lifecycle::startup_base(&c, crate::preferences::startup_plan(intent)).await;
    retire(&c);
    assert_eq!(result.unwrap_err().code, "PROXY_CONFLICT");
    assert_external_active();
}

#[tokio::test]
async fn hidden_tray_rejects_queued_off_before_monitor_refresh() {
    let c = fixture().await;
    c.proxy_set(true).await.unwrap();
    crate::proxy_commit_test::STATE.with_borrow_mut(|s| { s[0].flags = 1; s[0].flags_ui = 1; });
    let before = proxy::fallback_guard().unwrap();
    assert_eq!(c.tray_proxy_set(false).await.unwrap_err().code, "TRAY_MENU_STALE");
    assert_eq!(c.proxy_snapshot(), Some(false));
    assert_eq!(proxy::fallback_guard().unwrap(), before);
    assert!(proxy::journal_path().unwrap().exists());
    assert!(c.tray_proxy_set(true).await.unwrap().system_proxy.enabled);
    retire(&c);
}
