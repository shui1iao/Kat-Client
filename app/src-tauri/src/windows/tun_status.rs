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

impl NetworkController {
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
        let error = self.tun_error.lock().unwrap().clone();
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
