#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchStatus {
    #[serde(default)]
    pub intent: bool,
    #[serde(default)]
    pub cleanup_pending: bool,
    pub enabled: bool,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SwitchStatus {
    pub(super) fn confirm_proxy_enable(&self) -> Result<()> {
        if self.enabled && self.error.is_none() {
            return Ok(());
        }
        Err(Error::new(self.error.as_deref().unwrap_or("PROXY_READBACK"),
                       "系统代理开启未确认，请检查网络状态"))
    }

    fn cleaning(&self) -> bool {
        self.state == "cleanup_pending" || (self.cleanup_pending && self.state != "error")
    }

    pub fn tun_toggle_target(&self) -> Result<bool> {
        if self.cleaning() {
            return Err(Error::new("RECOVERY_PENDING", "正在清理 TUN，请稍后再切换"));
        }
        // Same rule as the sidebar: a live tunnel is turned off, even if its intent was lost.
        Ok(!(self.intent || self.enabled))
    }

    pub fn tray_status(&self) -> crate::tray_controls::TunStatus {
        use crate::tray_controls::{TunPhase, TunStatus};
        let phase = match self.state.as_str() {
            _ if self.cleaning() => Some(TunPhase::CleanupPending),
            _ if self.error.is_some() => Some(TunPhase::Error),
            "error" | "egress_bind_unsafe" => Some(TunPhase::Error),
            "waiting_network" => Some(TunPhase::WaitingNetwork),
            "starting" | "preparing" | "prepared" => Some(TunPhase::Starting),
            "stopping" => Some(TunPhase::Stopping),
            "recovering" => Some(TunPhase::Recovering),
            _ if self.intent && !self.enabled => Some(TunPhase::Recovering),
            _ => None,
        };
        TunStatus {
            intent: self.intent,
            enabled: self.enabled && self.state == "on" && phase.is_none(),
            phase,
        }
    }

    pub fn off() -> Self {
        Self {
            intent: false,
            cleanup_pending: false,
            enabled: false,
            state: "off".into(),
            error: None,
        }
    }
    pub fn error(code: &str) -> Self {
        Self {
            intent: false,
            cleanup_pending: false,
            enabled: false,
            state: "error".into(),
            error: Some(code.into()),
        }
    }
    pub fn on() -> Self {
        Self {
            intent: true,
            cleanup_pending: false,
            enabled: true,
            state: "on".into(),
            error: None,
        }
    }
}

// Both full reads and the monitor use the same native evidence. In particular,
// neither cleanup ownership nor an enabled bit in a transitional phase is ON.
pub(super) fn reported_tun(s: &Value) -> SwitchStatus {
    let mut tun = SwitchStatus::off();
    tun.cleanup_pending = s["cleanup_pending"] == true;
    tun.state = match s["state"].as_str() {
        Some("preparing" | "prepared") => "starting",
        Some("on") if s["enabled"] != true || s["cleanup_complete"] == true => "recovering",
        Some(state @ ("on" | "off" | "starting" | "stopping" | "waiting_network"
            | "recovering" | "egress_bind_unsafe" | "error" | "cleanup_pending")) => state,
        _ => "error",
    }.into();
    if tun.state == "error" {
        tun.error = Some("TUN_OPERATION_FAILED".into());
    } else if tun.cleanup_pending {
        tun.state = "cleanup_pending".into();
    }
    tun.enabled = tun.state == "on" && s["enabled"] == true;
    tun
}

// Cover ordinary overlap with the one-second monitor, not a stalled request
// (five seconds) or a long operation. Fast readers never renew the timestamp.
const TUN_FRESH: Duration = Duration::from_secs(3);

// Owned by operation, not by the TUN journal. A failed fallback must outlive
// the display cache without claiming the tunnel is still cleaning up.
pub(super) struct BaseRecovery {
    pub(super) guard: Result<super::proxy::FallbackGuard>,
    pub(super) remaining: u8,
    pub(super) error: Option<String>,
}

// Scoped to the replacement startup future, never inherited by the monitor,
// the crash watcher, or a suspended old operation on the same runtime thread.
#[cfg_attr(test, allow(dead_code))] // The monitor-only fixture has no replacement entry point.
#[derive(Clone, Copy)]
enum Replacement { Kernel, FailedUpdate }
tokio::task_local! {
    static REPLACEMENT: (Result<super::proxy::FallbackGuard>, bool, Replacement);
}

impl NetworkController {
    pub(super) fn enable_fallback_guard(&self) -> Result<super::proxy::FallbackGuard> {
        // TUN-only replacement has not written a proxy yet. When startup
        // already installed one, the journal and the pre-UAC state must match.
        if let Ok((guard, false, _)) = REPLACEMENT.try_with(Clone::clone) { return guard; }
        super::proxy::fallback_guard()
    }

    pub(super) fn restoring_tun_only_update(&self) -> bool {
        REPLACEMENT.try_with(|(_, proxy_first, kind)| {
            matches!(kind, Replacement::FailedUpdate) && !*proxy_first
        }).unwrap_or(false)
    }

    pub(super) fn base_error(&self) -> Option<String> {
        self.base_recovery.lock().unwrap().as_ref()?.error.clone()
    }

    pub(super) fn cancel_base_recovery(&self) {
        self.base_recovery.lock().unwrap().take();
        self.proxy_declined.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(super) fn fallback_allowed(&self) -> bool {
        if self.quit_waiting.load(std::sync::atomic::Ordering::SeqCst) { return false; }
        match REPLACEMENT.try_with(|(_, _, kind)| *kind) {
            Ok(Replacement::FailedUpdate) => self.lifecycle.snapshot() == (false, false, true, false),
            Ok(Replacement::Kernel) if self.lifecycle.snapshot() == (false, true, false, false) => true,
            _ => self.lifecycle.allow_crash_recovery(),
        }
    }

    // A lifecycle veto uses the existing CORE_BUSY code, but unlike a full
    // admission queue it must never schedule a later automatic write.
    pub(super) fn ensure_fallback_allowed(&self) -> Result<()> {
        if self.fallback_allowed() { return Ok(()); }
        self.stop_base_retries();
        Err(Error::new("CORE_BUSY", "退出或重启期间不恢复代理"))
    }

    pub(super) fn stop_base_retries(&self) {
        if let Some(task) = self.base_recovery.lock().unwrap().as_mut() {
            task.remaining = 0;
        }
    }

    pub(super) fn remember_proxy(&self, status: &SwitchStatus) {
        // A failed restore can leave the redirect installed. The next action
        // must target OFF; this is not confirmation of a successful enable.
        *self.last_proxy.lock().unwrap() = Some(status.enabled);
    }

    pub(crate) fn proxy_snapshot(&self) -> Option<bool> {
        *self.last_proxy.lock().unwrap()
    }

    pub(super) fn recheck_proxy(&self) {
        if let Ok(enabled) = super::proxy::enabled() {
            *self.last_proxy.lock().unwrap() = Some(enabled);
        }
    }

    pub(super) fn restore_proxy_unlocked(&self) -> Result<()> {
        let result = super::proxy::restore();
        if result.is_ok() {
            self.remember_proxy(&SwitchStatus::off());
        } else {
            self.recheck_proxy();
        }
        result
    }

    pub(crate) fn project_tray(&self, tray: &mut crate::tray_controls::MenuState) -> bool {
        let before = tray.revision();
        tray.set_tun_status(self.tun_snapshot().tray_status());
        if let Some(enabled) = self.proxy_snapshot() {
            tray.set_proxy_status(enabled);
        }
        before != tray.revision()
    }

    // Only an obsolete UAC prompt is dismissed by an already-withdrawn OFF.
    // Cleanup, ownership and fallback failures must remain visible.
    pub(super) fn clear_withdrawn_authorization(&self) {
        let authorization = |code: Option<&str>| matches!(code,
            Some("UAC_DENIED" | "TUN_WAITING_AUTHORIZATION" | "UAC_FAILED"));
        {
            let mut error = self.tun_error.lock().unwrap();
            if authorization(error.as_deref()) { *error = None; }
        }
        let mut cached = self.last_tun.lock().unwrap();
        if cached.as_ref().is_some_and(|(_, t)| authorization(t.error.as_deref())) {
            *cached = None;
        }
    }

    pub(super) fn remember_tun(&self, tun: &SwitchStatus) {
        *self.last_tun.lock().unwrap() = Some((std::time::Instant::now(), tun.clone()));
    }

    pub(super) fn confirm_tun_commit(&self, status: &Value) {
        use std::sync::atomic::Ordering;
        let mut tun = reported_tun(status);
        tun.intent = self.desired_tun.load(Ordering::SeqCst);
        self.remember_tun(&tun);
        self.tun_commit_confirmed.store(true, Ordering::SeqCst);
    }

    // Display only. Writers hold operation, including across monitor callbacks.
    // Never feed a fast read or a WebView response back into this cache.
    pub(crate) fn tun_snapshot(&self) -> SwitchStatus {
        use std::sync::atomic::Ordering;
        let cached = self.last_tun.lock().unwrap().clone();
        let desired = self.desired_tun.load(Ordering::SeqCst);
        let engaged = self.tun_engaged.load(Ordering::SeqCst);
        let fresh = cached
            .filter(|(at, t)| t.intent == desired && at.elapsed() <= TUN_FRESH)
            .map(|(_, t)| t);
        let error = self.tun_error.lock().unwrap().clone().or_else(|| self.base_error());
        let mut tun = if let Some(err) = error {
            SwitchStatus::error(&err)
        } else if engaged && !desired {
            SwitchStatus { state: "cleanup_pending".into(), cleanup_pending: true, ..SwitchStatus::off() }
        } else if !desired {
            fresh.filter(|t| t.state == "error").unwrap_or_else(SwitchStatus::off)
        } else if engaged && !self.core.as_ref().is_some_and(|c| {
            c.elevated() && !matches!(*c.life().borrow(), crate::supervisor::Life::Exited(_))
        }) {
            SwitchStatus::error("RECOVERY_PENDING")
        } else if engaged && !self.tun_commit_confirmed.load(Ordering::SeqCst) {
            // A waiting-network retry can be in prepare on every monitor tick.
            fresh.filter(|t| t.state == "waiting_network").unwrap_or_else(||
                SwitchStatus { state: "starting".into(), ..SwitchStatus::off() })
        } else {
            fresh.filter(|t| !t.enabled || engaged).unwrap_or_else(||
                SwitchStatus { state: "recovering".into(), ..SwitchStatus::off() })
        };
        tun.intent = desired;
        tun
    }
}
