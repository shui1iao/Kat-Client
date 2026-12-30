//! Confirmed main-window projection; actions use its same apply/network paths.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunPhase { WaitingNetwork, Recovering, Starting, Stopping, CleanupPending, Error }

// Native-only evidence; the WebView snapshot carries intent, not confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunStatus {
    pub intent: bool,
    pub enabled: bool,
    pub phase: Option<TunPhase>,
}

impl TunPhase {
    fn title(self) -> &'static str {
        match self {
            Self::WaitingNetwork => "TUN 等待网络",
            Self::Recovering => "TUN 恢复中",
            Self::Starting => "TUN 启动中",
            Self::Stopping => "TUN 关闭中",
            Self::CleanupPending => "TUN 清理中",
            Self::Error => "TUN 异常",
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub ready: bool,
    pub busy: bool,
    pub mode: String,
    pub system_proxy: bool,
    // The command target follows intent, but a check mark requires actual takeover.
    pub tun: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_phase: Option<TunPhase>,
    pub proxy_ready: bool,
    pub tun_ready: bool,
    pub groups: Vec<Group>,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub socks_port: Option<u16>,
    #[serde(default)]
    pub mixed_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    pub label: String,
    pub kind: String,
    pub fixed: Option<String>,
    pub current: Option<String>,
    pub members: Vec<Member>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    pub label: String,
    #[serde(default)]
    pub probe_ms: Option<u32>,
    #[serde(default)]
    pub probe_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Mode { mode: String },
    SystemProxy { enabled: bool },
    Tun { enabled: bool },
    Member { group: String, member: String, unpin: bool },
    CopyProxyEnv { shell: String },
    RestartCore,
    RestartApp,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    pub id: String,
    pub title: String,
    pub enabled: bool,
    pub checked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tone: Option<String>,
    pub children: Vec<Node>,
    #[serde(skip)]
    pub action: Option<Action>,
}

impl Node {
    fn item(id: &str, title: &str, enabled: bool) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            enabled,
            checked: None,
            detail: None,
            tone: None,
            children: vec![],
            action: None,
        }
    }
    fn check(id: &str, title: &str, enabled: bool, checked: bool, action: Action) -> Self {
        Self {
            checked: Some(checked),
            action: Some(action),
            ..Self::item(id, title, enabled)
        }
    }
    fn sep() -> Self {
        Self::item("", "", false)
    }

    /// Structural and semantic equality ignoring pure display metadata (`detail` / `tone`),
    /// so background latency probe refreshes never invalidate menu action revisions.
    pub fn semantic_eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.title == other.title
            && self.enabled == other.enabled
            && self.checked == other.checked
            && self.action == other.action
            && self.children.len() == other.children.len()
            && self
                .children
                .iter()
                .zip(&other.children)
                .all(|(a, b)| a.semantic_eq(b))
    }
}

fn menu_semantic_eq(a: &[Node], b: &[Node]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.semantic_eq(y))
}

pub fn latency_badge(probe_ms: Option<u32>, probe_error: bool) -> (Option<String>, Option<String>) {
    if probe_error {
        return (Some("超时".into()), Some("bad".into()));
    }
    match probe_ms {
        Some(ms) => {
            // The same steps as latencyTone in src/lib/format.ts.
            let tone = if ms < 200 {
                "ok"
            } else if ms < 300 {
                "mid"
            } else {
                "bad"
            };
            (Some(format!("{ms} ms")), Some(tone.into()))
        }
        None => (None, None),
    }
}

pub fn format_proxy_env(
    shell: &str,
    http_port: Option<u16>,
    socks_port: Option<u16>,
) -> Option<String> {
    let http = http_port.filter(|&p| p > 0)?;
    let socks = socks_port.filter(|&p| p > 0)?;
    match shell {
        "powershell" => Some(format!(
            "$env:HTTP_PROXY=\"http://127.0.0.1:{http}\"; $env:HTTPS_PROXY=\"http://127.0.0.1:{http}\"; $env:ALL_PROXY=\"socks5://127.0.0.1:{socks}\""
        )),
        "cmd" => Some(format!(
            "set \"HTTP_PROXY=http://127.0.0.1:{http}\" && set \"HTTPS_PROXY=http://127.0.0.1:{http}\" && set \"ALL_PROXY=socks5://127.0.0.1:{socks}\""
        )),
        "bash" => Some(format!(
            "export http_proxy=http://127.0.0.1:{http} https_proxy=http://127.0.0.1:{http} all_proxy=socks5://127.0.0.1:{socks}"
        )),
        _ => None,
    }
}

#[cfg(windows)]
pub fn set_clipboard_text(text: &str) -> crate::error::Result<()> {
    use crate::error::Error;
    use windows_sys::Win32::{
        Foundation::{GlobalFree, HGLOBAL},
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        },
    };
    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide
        .len()
        .checked_mul(2)
        .ok_or_else(|| Error::new("CLIPBOARD_FAILED", "剪贴板文本过大"))?;
    unsafe {
        let mut opened = false;
        for attempt in 0..5 {
            if OpenClipboard(std::ptr::null_mut()) != 0 {
                opened = true;
                break;
            }
            if attempt < 4 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        if !opened {
            return Err(Error::new("CLIPBOARD_FAILED", "无法打开系统剪贴板"));
        }
        if EmptyClipboard() == 0 {
            CloseClipboard();
            return Err(Error::new("CLIPBOARD_FAILED", "无法清空系统剪贴板"));
        }
        let hmem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if hmem.is_null() {
            CloseClipboard();
            return Err(Error::new("CLIPBOARD_FAILED", "无法分配剪贴板内存"));
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return Err(Error::new("CLIPBOARD_FAILED", "无法锁定剪贴板内存"));
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return Err(Error::new("CLIPBOARD_FAILED", "写入系统剪贴板失败"));
        }
        CloseClipboard();
    }
    Ok(())
}

impl Snapshot {
    pub fn valid(&self) -> bool {
        self.groups.len() <= 128
            && ["", "rule", "global", "direct"].contains(&self.mode.as_str())
            && self.groups.iter().all(|g| {
                g.name.len() <= 1024
                    && g.label.len() <= 1024
                    && g.members.len() <= 10000
                    && g.members
                        .iter()
                        .all(|m| m.name.len() <= 1024 && m.label.len() <= 1024)
            })
    }

    // A probe-only refresh cannot change any action, label, check or ordering.
    // Avoid building two complete menu trees just to discard their badges.
    fn same_menu_inputs(&self, next: &Self) -> bool {
        self.mode == next.mode
            && self.system_proxy == next.system_proxy
            && self.tun == next.tun
            && self.tun_phase == next.tun_phase
            && self.proxy_ready == next.proxy_ready
            && self.tun_ready == next.tun_ready
            && self.groups.len() == next.groups.len()
            && self.groups.iter().zip(&next.groups).all(|(a, b)| {
                a.name == b.name && a.label == b.label && a.kind == b.kind
                    && a.fixed == b.fixed && a.current == b.current
                    && a.members.len() == b.members.len()
                    && a.members.iter().zip(&b.members).all(|(x, y)| x.name == y.name && x.label == y.label)
            })
    }

    pub fn menu(&self) -> Vec<Node> {
        self.menu_with_busy(self.busy, false, None)
    }

    fn menu_with_busy(&self, busy: bool, tun_enabled: bool, hidden_service: Option<bool>) -> Vec<Node> {
        let enabled = self.ready && !busy;
        let current_mode = match self.mode.as_str() {
            "rule" => "规则",
            "global" => "全局",
            "direct" => "直连",
            _ => "未就绪",
        };
        let mut mode = Node::item("mode", &format!("模式：{current_mode}"), enabled);
        for (m, label) in [("rule", "规则"), ("global", "全局"), ("direct", "直连")] {
            mode.children.push(Node::check(
                &format!("k3-mode-{m}"),
                label,
                enabled,
                self.mode == m,
                Action::Mode { mode: m.into() },
            ));
        }

        let mut groups = Node::item("groups", "策略组", enabled);
        let mut selects = 0;
        for (i, g) in self.groups.iter().enumerate() {
            if g.kind == "select" {
                if selects >= 8 {
                    continue;
                }
                selects += 1;
            } else if g.fixed.is_none()
                || !["smart", "url-test", "fallback", "load-balance"].contains(&g.kind.as_str())
            {
                continue;
            }
            // A check marks the preference; the title also names the live
            // standby. Missing/filtered members are never presented as exits.
            let active = g.current.as_ref().and_then(|name| {
                g.members.iter().find(|m| &m.name == name)
            });
            let current = if let Some(pin) = &g.fixed {
                let label = g.members.iter().find(|m| &m.name == pin)
                    .map(|m| m.label.as_str()).unwrap_or(pin.as_str());
                match active {
                    Some(m) if &m.name != pin => format!("{} 暂代 · 固定 {}", m.label, label),
                    Some(_) => format!("固定 {}", label),
                    None => format!("无当前出口 · 固定 {}", label),
                }
            } else {
                active.map(|m| m.label.clone()).unwrap_or_else(|| "未选择".into())
            };
            let mut group = Node::item(
                &format!("k3-group-{i}"),
                &format!("{}：{}", g.label, current),
                enabled,
            );
            if g.kind != "select" {
                group.children.push(Node::check(
                    &format!("k3-member-{i}-auto"),
                    "自动",
                    enabled,
                    g.fixed.is_none(),
                    Action::Member {
                        group: g.name.clone(),
                        member: String::new(),
                        unpin: true,
                    },
                ));
            }
            for (j, m) in g.members.iter().enumerate() {
                let (detail, tone) = latency_badge(m.probe_ms, m.probe_error);
                let mut child = Node::check(
                    &format!("k3-member-{i}-{j}"),
                    &m.label,
                    enabled,
                    g.fixed.as_ref().or(active.map(|item| &item.name)) == Some(&m.name),
                    Action::Member {
                        group: g.name.clone(),
                        member: m.name.clone(),
                        unpin: false,
                    },
                );
                child.detail = detail;
                child.tone = tone;
                group.children.push(child);
            }
            groups.children.push(group);
        }
        if groups.children.is_empty() {
            groups.enabled = false;
        }

        let can_copy = self.http_port.unwrap_or(0) != 0 && self.socks_port.unwrap_or(0) != 0;
        let mut copy_proxy = Node::item("copy-proxy", "复制代理命令", can_copy);
        for (id, title, shell) in [
            ("k3-copy-ps", "PowerShell", "powershell"),
            ("k3-copy-cmd", "CMD", "cmd"),
            ("k3-copy-bash", "Bash / Zsh", "bash"),
        ] {
            copy_proxy.children.push(Node {
                action: Some(Action::CopyProxyEnv {
                    shell: shell.into(),
                }),
                ..Node::item(id, title, can_copy)
            });
        }

        vec![
            Node::item("show", "显示主窗口", true),
            Node::sep(),
            mode,
            Node::check(
                "k3-proxy",
                "系统代理",
                (enabled && self.proxy_ready) || (!busy && hidden_service.is_some()),
                self.system_proxy,
                Action::SystemProxy {
                    enabled: !self.system_proxy,
                },
            ),
            Node::check(
                "k3-tun",
                self.tun_phase.map_or("TUN", TunPhase::title),
                !busy && self.tun_phase != Some(TunPhase::CleanupPending)
                    && ((self.ready && self.tun_ready) || hidden_service.is_some_and(|installed| installed || self.tun)),
                tun_enabled && self.tun_phase.is_none(),
                Action::Tun { enabled: !self.tun },
            ),
            Node::sep(),
            groups,
            Node::sep(),
            copy_proxy,
            Node::sep(),
            Node {
                action: Some(Action::RestartCore),
                ..Node::item("restart", "重启内核", !busy)
            },
            Node {
                action: Some(Action::RestartApp),
                ..Node::item("restart-app", "重启应用", !busy)
            },
            Node::sep(),
            Node {
                action: Some(Action::Quit),
                ..Node::item("quit", "恢复网络并退出", true)
            },
        ]
    }

    pub fn action(&self, id: &str) -> Option<Action> {
        find_enabled_leaf(self.menu(), id)?.action
    }
}

// One mutex in Host owns this projection, its revision and delivery admission.
// Identical polling syncs do not invalidate menu item IDs.
#[derive(Debug)]
pub struct MenuState {
    pub snapshot: Snapshot,
    pub theme: &'static str,
    revision: u64,
    pub listener_ready: bool,
    webview_synced: bool,
    // Native startup evidence only. Never infer document/mode readiness from ports.
    hidden_service: Option<bool>,
    pub pending: Option<String>,
    delivery: u64,
    native_busy: bool,
    headless_busy: bool,
    tun_enabled: bool,
}

impl Default for MenuState {
    fn default() -> Self {
        Self {
            snapshot: Snapshot::default(),
            theme: "system",
            revision: 1,
            listener_ready: false,
            webview_synced: false,
            hidden_service: None,
            pending: None,
            delivery: 0,
            native_busy: false,
            headless_busy: false,
            tun_enabled: false,
        }
    }
}

#[derive(Serialize)]
pub struct MenuReply {
    pub revision: String,
    pub nodes: Vec<Node>,
    pub theme: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Delivery {
    pub delivery_id: String,
    #[serde(flatten)]
    pub action: Action,
}

fn find_enabled_leaf(nodes: Vec<Node>, id: &str) -> Option<Node> {
    for n in nodes {
        if n.id == id {
            return if n.enabled && n.children.is_empty() {
                Some(n)
            } else {
                None
            };
        }
        if n.enabled {
            if let Some(v) = find_enabled_leaf(n.children, id) {
                return Some(v);
            }
        }
    }
    None
}

impl MenuState {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    fn changed(&mut self) {
        self.revision = self.revision.checked_add(1).expect("tray revision exhausted");
    }
    #[cfg(any(all(windows, feature = "desktop"), test))]
    pub(crate) fn invalidate_hidden_ports(&mut self) -> bool {
        if self.webview_synced || (self.snapshot.http_port.is_none() && self.snapshot.socks_port.is_none()) {
            return false;
        }
        self.hidden_service = None;
        self.snapshot.http_port = None;
        self.snapshot.socks_port = None;
        self.changed();
        true
    }

    #[cfg(any(all(windows, feature = "desktop"), test))]
    pub(crate) fn seed_hidden_ports(&mut self, status: &serde_json::Value, service: Option<bool>) -> bool {
        if self.listener_ready || self.webview_synced || status["runtime"]["state"] != "running" {
            return false;
        }
        let Some(ports) = crate::apply_policy::runtime_ports_from_status(status) else {
            return false;
        };
        if ports.http == 0 || ports.socks == 0
            || (self.snapshot.http_port == Some(ports.http) && self.snapshot.socks_port == Some(ports.socks)
                && self.hidden_service == service)
        {
            return false;
        }
        self.hidden_service = service;
        self.snapshot.http_port = Some(ports.http);
        self.snapshot.socks_port = Some(ports.socks);
        self.changed();
        true
    }

    pub fn sync(&mut self, snapshot: Snapshot) {
        // Even a default/empty WebView snapshot supersedes an in-flight native status request.
        if self.hidden_service.take().is_some() { self.changed(); }
        self.webview_synced = true;
        self.update_snapshot(snapshot);
    }

    fn update_snapshot(&mut self, snapshot: Snapshot) {
        // Only structural/semantic changes (ready, busy, item set, titles, checked/enabled states,
        // actions, or order) bump revision; pure latency detail/tone refreshes update snapshot silently.
        if self.snapshot.ready != snapshot.ready
            || self.snapshot.busy != snapshot.busy
            || self.snapshot.http_port != snapshot.http_port
            || self.snapshot.socks_port != snapshot.socks_port
            || (!self.snapshot.same_menu_inputs(&snapshot)
                && !menu_semantic_eq(&self.snapshot.menu(), &snapshot.menu()))
        {
            self.changed();
        }
        self.snapshot = snapshot;
    }
    pub fn native_busy(&mut self, busy: bool) {
        if self.native_busy != busy {
            self.native_busy = busy;
            self.changed();
        }
    }
    pub fn is_busy(&self) -> bool {
        self.snapshot.busy || self.native_busy || self.headless_busy
    }
    pub fn headless_busy(&self) -> bool {
        self.headless_busy
    }
    pub fn begin_headless(&mut self) -> Option<String> {
        if self.headless_busy || self.pending.is_some() {
            return None;
        }
        self.delivery = self
            .delivery
            .checked_add(1)
            .expect("tray delivery exhausted");
        let token = format!("headless-{}", self.delivery);
        self.pending = Some(token.clone());
        self.headless_busy = true;
        self.changed();
        Some(token)
    }
    pub fn finish_headless(&mut self, token: &str) {
        if self.pending.as_deref() == Some(token) {
            self.pending = None;
        }
        if self.headless_busy {
            self.headless_busy = false;
            self.changed();
        }
    }
    pub fn nodes(&self) -> Vec<Node> {
        let hidden = if self.listener_ready { None } else { self.hidden_service };
        self.snapshot.menu_with_busy(self.is_busy(), self.tun_enabled, hidden)
    }
    pub fn theme(&mut self, theme: &'static str) {
        if self.theme != theme {
            self.theme = theme;
            self.changed();
        }
    }
    pub fn reply(&mut self) -> MenuReply {
        MenuReply {
            revision: self.revision.to_string(),
            nodes: self.nodes(),
            theme: self.theme,
        }
    }

    fn selected_leaf(&self, revision: &str, id: &str) -> crate::error::Result<Option<Node>> {
        use crate::error::Error;
        if revision != self.revision.to_string() {
            return Err(Error::new(
                "TRAY_MENU_STALE",
                "托盘状态已更新，请重新打开菜单后选择",
            ));
        }
        Ok(find_enabled_leaf(self.nodes(), id))
    }

    /// Host-direct clipboard copy selection: validates revision and enabled leaf node,
    /// works regardless of main-window listener state or busy/pending flags.
    pub fn select_copy_proxy(&self, revision: &str, id: &str) -> crate::error::Result<Option<String>> {
        use crate::error::Error;
        let Some(node) = self.selected_leaf(revision, id)? else {
            return Ok(None);
        };
        if let Some(Action::CopyProxyEnv { shell }) = node.action {
            let cmd = format_proxy_env(&shell, self.snapshot.http_port, self.snapshot.socks_port)
                .ok_or_else(|| Error::new("INVALID_PARAMS", "不支持的终端类型"))?;
            return Ok(Some(cmd));
        }
        Ok(None)
    }

    pub fn deliver_action(&mut self, action: Action) -> crate::error::Result<Delivery> {
        use crate::error::Error;
        if !self.listener_ready {
            return Err(Error::new(
                "TRAY_MAIN_NOT_READY",
                "主窗口操作入口尚未准备好，请在主窗口完成操作",
            ));
        }
        if self.pending.is_some() {
            return Err(Error::new(
                "CORE_BUSY",
                "上一项托盘操作尚未确认接收，请先查看主窗口",
            ));
        }
        self.delivery = self
            .delivery
            .checked_add(1)
            .expect("tray delivery exhausted");
        let id = self.delivery.to_string();
        self.pending = Some(id.clone());
        Ok(Delivery {
            delivery_id: id,
            action,
        })
    }

    fn selected_action(&self, revision: &str, id: &str) -> crate::error::Result<Option<Action>> {
        use crate::error::Error;
        let node = self.selected_leaf(revision, id)?.ok_or_else(|| {
            Error::new("ACTION_DENIED", "该托盘菜单项不存在、已禁用或不是可执行项")
        })?;
        if id == "show" {
            return Ok(None);
        }
        node.action.map(Some).ok_or_else(|| Error::new("ACTION_DENIED", "该托盘菜单项不能执行"))
    }

    pub fn select(&mut self, revision: &str, id: &str) -> crate::error::Result<Option<Delivery>> {
        self.selected_action(revision, id)?.map(|action| self.deliver_action(action)).transpose()
    }

    pub fn select_headless(
        &mut self,
        revision: &str,
        id: &str,
    ) -> crate::error::Result<Option<(String, Action)>> {
        use crate::error::Error;
        if self.headless_busy || self.pending.is_some() {
            return Err(Error::new("CORE_BUSY", "上一项托盘操作尚未完成，请稍后重试"));
        }
        let Some(action) = self.selected_action(revision, id)? else {
            return Ok(None);
        };
        let token = self
            .begin_headless()
            .ok_or_else(|| Error::new("CORE_BUSY", "上一项托盘操作尚未完成，请稍后重试"))?;
        Ok(Some((token, action)))
    }

    // Merge before comparing revisions. A delayed WebView sync must not resurrect
    // an old cleanup, nor let its temporary tun_ready=false latch the menu shut.
    pub fn sync_with_tun(&mut self, mut snapshot: Snapshot, tun: TunStatus) {
        if snapshot.tun_phase == Some(TunPhase::CleanupPending) {
            snapshot.tun_ready = self.snapshot.tun_ready || tun.phase != Some(TunPhase::CleanupPending);
        }
        snapshot.tun = tun.intent;
        snapshot.tun_phase = tun.phase;
        if self.tun_enabled != tun.enabled {
            self.tun_enabled = tun.enabled;
            self.changed();
        }
        self.sync(snapshot);
    }

    pub fn set_proxy_status(&mut self, enabled: bool) {
        if self.snapshot.system_proxy != enabled {
            self.snapshot.system_proxy = enabled;
            self.changed();
        }
    }

    pub fn set_tun_status(&mut self, tun: TunStatus) -> bool {
        if self.snapshot.tun == tun.intent && self.snapshot.tun_phase == tun.phase
            && self.tun_enabled == tun.enabled {
            return false;
        }
        if self.snapshot.tun_phase == Some(TunPhase::CleanupPending)
            && tun.phase != Some(TunPhase::CleanupPending) {
            self.snapshot.tun_ready = true;
        }
        self.snapshot.tun = tun.intent;
        self.snapshot.tun_phase = tun.phase;
        self.tun_enabled = tun.enabled;
        self.changed();
        true
    }

    pub fn apply_headless_result(&mut self, action: &Action) {
        let mut next = self.snapshot.clone();
        match action {
            Action::SystemProxy { enabled } => {
                next.system_proxy = *enabled;
            }
            // Requests never establish a route. Only set_tun_status can do that.
            Action::Tun { .. } => return,
            Action::Mode { mode } => {
                next.mode = mode.clone();
            }
            Action::Member {
                group,
                member,
                unpin,
            } => {
                if let Some(g) = next.groups.iter_mut().find(|g| &g.name == group) {
                    if *unpin {
                        g.fixed = None;
                    } else if g.kind == "select" {
                        g.current = Some(member.clone());
                    } else {
                        g.fixed = Some(member.clone());
                        // Wait for the next runtime snapshot before calling a
                        // pre-switch choice a standby for this preference.
                        g.current = None;
                    }
                }
            }
            _ => {}
        }
        self.update_snapshot(next);
    }

    pub fn acknowledge(&mut self, id: &str) -> crate::error::Result<()> {
        if self.pending.as_deref() != Some(id) {
            return Err(crate::error::Error::new(
                "TRAY_DELIVERY_STALE",
                "托盘操作的接收凭据已失效；不会执行或重放旧操作",
            ));
        }
        self.pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Snapshot {
        Snapshot {
            ready: true,
            busy: false,
            mode: "rule".into(),
            proxy_ready: true,
            tun_ready: true,
            http_port: Some(7890),
            socks_port: Some(7891),
            ..Default::default()
        }
    }

    fn member(name: &str, label: &str) -> Member {
        Member {
            name: name.into(),
            label: label.into(),
            probe_ms: None,
            probe_error: false,
        }
    }

    #[test]
    fn hidden_default_network_controls_admit_only_confirmed_actions() {
        let mut state = MenuState::default();
        let cold = state.reply();
        assert_eq!(state.select_headless(&cold.revision, "k3-proxy").unwrap_err().code, "ACTION_DENIED");
        let status = serde_json::json!({"runtime":{"state":"running"},"local":{
            "http":{"host":"127.0.0.1","port":18080,"ready":true},
            "socks":{"host":"127.0.0.1","port":11080,"ready":true}
        }});
        assert!(state.seed_hidden_ports(&status, Some(false)));
        let revision = state.reply().revision;
        assert_eq!(state.select_headless(&revision, "k3-tun").unwrap_err().code, "ACTION_DENIED");
        assert!(state.seed_hidden_ports(&status, Some(true)));
        state.set_proxy_status(true);
        state.set_tun_status(TunStatus { intent:false, enabled:false, phase:None });
        for (id, action) in [("k3-proxy", Action::SystemProxy { enabled:false }),
                             ("k3-tun", Action::Tun { enabled:true })] {
            let revision = state.reply().revision;
            let (token, selected) = state.select_headless(&revision, id).unwrap().expect(id);
            assert_eq!(selected, action);
            state.finish_headless(&token);
        }
        let revision = state.reply().revision;
        assert_eq!(state.select_headless(&revision, "k3-mode-global").unwrap_err().code, "ACTION_DENIED");
        assert!(state.invalidate_hidden_ports());
        let revision = state.reply().revision;
        assert_eq!(state.select_headless(&revision, "k3-proxy").unwrap_err().code, "ACTION_DENIED");
    }

    #[test]
    fn hidden_copy_requires_both_confirmed_ports_and_rejects_stale_revision() {
        let mut state = MenuState::default();
        let cold = state.reply();
        assert!(state.select_copy_proxy(&cold.revision, "k3-copy-ps").unwrap().is_none());
        let mut status = serde_json::json!({"runtime":{"state":"running"},"local":{
            "http":{"host":"0.0.0.0","port":18080,"ready":true},
            "socks":{"host":"127.0.0.1","port":11080,"ready":false}
        }});
        assert!(!state.seed_hidden_ports(&status, None));
        status["local"]["socks"]["ready"] = true.into();
        assert!(state.seed_hidden_ports(&status, None));
        let revision = state.reply().revision;
        let cmd = state.select_copy_proxy(&revision, "k3-copy-ps").unwrap().unwrap();
        assert!(cmd.contains("127.0.0.1:18080") && cmd.contains("127.0.0.1:11080"));
        let mut next = state.snapshot.clone();
        next.http_port = Some(18081);
        state.sync(next);
        assert!(!state.seed_hidden_ports(&status, None));
        assert!(state.select_copy_proxy(&revision, "k3-copy-ps").is_err());
    }

    #[test]
    fn hidden_restart_and_exit_drop_old_ports_until_new_runtime_is_confirmed() {
        let mut state = MenuState::default();
        let mut status = serde_json::json!({"runtime":{"state":"running"},"local":{
            "http":{"host":"127.0.0.1","port":18080,"ready":true},
            "socks":{"host":"127.0.0.1","port":11080,"ready":true}
        }});
        assert!(state.seed_hidden_ports(&status, None));
        state.apply_headless_result(&Action::SystemProxy { enabled: true });
        let old = state.reply().revision;
        assert!(state.invalidate_hidden_ports());
        assert!(state.select_copy_proxy(&old, "k3-copy-ps").is_err());
        let cleared = state.reply().revision;
        assert!(state.select_copy_proxy(&cleared, "k3-copy-ps").unwrap().is_none());
        status["runtime"]["state"] = "stopped".into();
        assert!(!state.seed_hidden_ports(&status, None));
        status["runtime"]["state"] = "running".into();
        status["local"]["http"]["port"] = 18081.into();
        status["local"]["socks"]["port"] = 11081.into();
        assert!(state.seed_hidden_ports(&status, None));
        state.apply_headless_result(&Action::RestartCore);
        assert!(state.snapshot.system_proxy);
        let new = state.reply().revision;
        let cmd = state.select_copy_proxy(&new, "k3-copy-ps").unwrap().unwrap();
        assert!(cmd.contains("127.0.0.1:18081") && cmd.contains("127.0.0.1:11081"));
        assert!(state.invalidate_hidden_ports());
        assert!(!state.invalidate_hidden_ports());
        assert!(state.select_copy_proxy(&new, "k3-copy-ps").is_err());

        for snapshot in [fixture(), Snapshot::default()] {
            state.sync(snapshot.clone());
            assert!(!state.invalidate_hidden_ports());
            assert!(!state.seed_hidden_ports(&status, None));
            assert_eq!(state.snapshot, snapshot);
        }
    }

    #[test]
    fn exact_order_radio_checks_and_confirmed_sync() {
        let mut s = fixture();
        let nodes = s.menu();
        assert_eq!(
            nodes.iter().map(|n| n.title.as_str()).collect::<Vec<_>>(),
            vec![
                "显示主窗口",
                "",
                "模式：规则",
                "系统代理",
                "TUN",
                "",
                "策略组",
                "",
                "复制代理命令",
                "",
                "重启内核",
                "重启应用",
                "",
                "恢复网络并退出"
            ]
        );
        assert_eq!(
            nodes[2].children.iter().filter(|n| n.checked == Some(true)).count(),
            1
        );
        assert_eq!(
            s.action("k3-mode-global"),
            Some(Action::Mode {
                mode: "global".into()
            })
        );
        assert_eq!(
            s.action("k3-copy-ps"),
            Some(Action::CopyProxyEnv {
                shell: "powershell".into()
            })
        );
        assert_eq!(
            s.action("k3-copy-cmd"),
            Some(Action::CopyProxyEnv {
                shell: "cmd".into()
            })
        );
        assert_eq!(
            s.action("k3-copy-bash"),
            Some(Action::CopyProxyEnv {
                shell: "bash".into()
            })
        );
        s.mode = "global".into();
        s.system_proxy = true;
        s.tun = true;
        assert_eq!(s.menu()[4].checked, Some(false)); // intent alone is not proof
        let mut state = MenuState::default();
        state.sync_with_tun(s.clone(), TunStatus { intent: true, enabled: true, phase: None });
        let after = state.nodes();
        assert_eq!(after[2].children[1].checked, Some(true));
        assert_eq!(after[3].checked, Some(true));
        assert_eq!(after[4].checked, Some(true));
        assert_eq!(
            s.action("k3-proxy"),
            Some(Action::SystemProxy { enabled: false })
        );
        s.busy = true;
        assert_eq!(s.action("k3-mode-rule"), None);
        assert_eq!(s.action("k3-tun"), None);
    }

    #[test]
    fn tun_target_uses_intent_but_only_confirmed_takeover_is_checked() {
        let mut state = MenuState::default();
        state.sync(fixture());
        state.apply_headless_result(&Action::Tun { enabled: true });
        assert_eq!(state.nodes()[4].checked, Some(false));
        for (intent, enabled, phase) in [
            (true, false, Some(TunPhase::WaitingNetwork)),
            (true, false, Some(TunPhase::Recovering)),
            (true, false, None),
            (true, true, None),
            (false, true, None),
            (false, false, Some(TunPhase::Error)),
        ] {
            let status = TunStatus { intent, enabled, phase };
            state.set_tun_status(status);
            let revision = state.revision();
            assert!(!state.set_tun_status(status));
            assert_eq!(revision, state.revision());
            let tun = &state.nodes()[4];
            assert_eq!(tun.action, Some(Action::Tun { enabled: !intent }));
            assert_eq!(tun.checked, Some(enabled));
        }
    }

    #[test]
    fn delayed_webview_snapshot_cannot_relock_or_resurrect_tun() {
        let mut state = MenuState::default();
        let pending = TunStatus { intent: false, enabled: false, phase: Some(TunPhase::CleanupPending) };
        let off = TunStatus { phase: None, ..pending };
        let mut delayed = fixture();
        delayed.tun_phase = pending.phase;
        delayed.tun_ready = false;
        state.sync_with_tun(delayed.clone(), pending);
        assert!(!state.nodes()[4].enabled);
        assert!(state.set_tun_status(off));
        assert!(state.nodes()[4].enabled);
        let revision = state.revision();
        state.sync_with_tun(delayed, off);
        let mut old_on = fixture();
        old_on.tun = true;
        state.sync_with_tun(old_on, off);
        assert_eq!(revision, state.revision());
        assert_eq!(state.nodes()[4].checked, Some(false));
        assert_eq!(state.nodes()[4].action, Some(Action::Tun { enabled: true }));
        assert!(state.nodes()[4].enabled);
        let mut not_ready = fixture();
        not_ready.tun_ready = false;
        state.sync_with_tun(not_ready, off);
        assert!(!state.nodes()[4].enabled);
    }

    #[test]
    fn config_order_limit_fixed_auto_dynamic_members_and_stale_ids() {
        let mut s = fixture();
        for i in 0..10 {
            s.groups.push(Group {
                name: format!("g{i}"),
                label: format!("G{i}"),
                kind: "select".into(),
                fixed: None,
                current: Some("a".into()),
                members: vec![member("a", "A"), member("b", "B")],
            });
        }
        s.groups.insert(
            1,
            Group {
                name: "auto".into(),
                label: "自动组".into(),
                kind: "url-test".into(),
                fixed: Some("b".into()),
                current: Some("a".into()),
                members: vec![member("b", "B")],
            },
        );
        let menu = s.menu();
        let groups = &menu[6].children;
        assert_eq!(groups.len(), 9);
        assert_eq!(groups[1].children[1].checked, Some(true));
        assert_eq!(groups[1].title, "自动组：无当前出口 · 固定 B");
        assert_eq!(
            s.action("k3-member-1-auto"),
            Some(Action::Member {
                group: "auto".into(),
                member: "".into(),
                unpin: true
            })
        );
        assert!(s.action("k3-member-10-0").is_none());
        s.groups.clear();
        assert!(s.action("k3-member-1-auto").is_none());
    }

    #[test]
    fn latency_detail_tone_and_copy_proxy_env_formatting_and_compat() {
        // Old snapshot JSON without new fields deserializes cleanly.
        let old_json = serde_json::json!({
            "ready": true,
            "busy": false,
            "mode": "rule",
            "system_proxy": false,
            "tun": false,
            "proxy_ready": true,
            "tun_ready": false,
            "groups": [{
                "name": "Proxy",
                "label": "代理",
                "kind": "select",
                "fixed": null,
                "current": "n1",
                "members": [{"name": "n1", "label": "香港"}]
            }]
        });
        let snap: Snapshot = serde_json::from_value(old_json).unwrap();
        assert_eq!(snap.http_port, None);
        assert_eq!(snap.socks_port, None);
        assert_eq!(snap.mixed_port, None);
        assert_eq!(snap.groups[0].members[0].probe_ms, None);
        assert!(!snap.groups[0].members[0].probe_error);

        // Latency tiers & JSON omission when None.
        let mut s = fixture();
        s.http_port = Some(8890);
        s.socks_port = Some(8891);
        s.groups.push(Group {
            name: "Proxy".into(),
            label: "代理".into(),
            kind: "select".into(),
            fixed: None,
            current: Some("fast".into()),
            members: vec![
                Member { name: "fast".into(), label: "HK".into(), probe_ms: Some(42), probe_error: false },
                Member { name: "mid".into(), label: "JP".into(), probe_ms: Some(199), probe_error: false },
                Member { name: "slow".into(), label: "US".into(), probe_ms: Some(200), probe_error: false },
                Member { name: "dead".into(), label: "SG".into(), probe_ms: Some(12), probe_error: true },
                Member { name: "untested".into(), label: "TW".into(), probe_ms: None, probe_error: false },
            ],
        });
        let children = &s.menu()[6].children[0].children;
        assert_eq!((children[0].detail.as_deref(), children[0].tone.as_deref()), (Some("42 ms"), Some("ok")));
        assert_eq!((children[1].detail.as_deref(), children[1].tone.as_deref()), (Some("199 ms"), Some("ok")));
        assert_eq!((children[2].detail.as_deref(), children[2].tone.as_deref()), (Some("200 ms"), Some("mid")));
        assert_eq!(latency_badge(Some(299), false).1.as_deref(), Some("mid"));
        assert_eq!(latency_badge(Some(300), false).1.as_deref(), Some("bad"));
        assert_eq!((children[3].detail.as_deref(), children[3].tone.as_deref()), (Some("超时"), Some("bad")));
        assert_eq!((children[4].detail.as_deref(), children[4].tone.as_deref()), (None, None));
        let untested_json = serde_json::to_value(&children[4]).unwrap();
        assert!(untested_json.get("detail").is_none());
        assert!(untested_json.get("tone").is_none());

        // Never infer default ports from a missing projection.
        assert!(format_proxy_env("powershell", None, Some(7891)).is_none());
        assert!(format_proxy_env("cmd", Some(7890), Some(0)).is_none());
        assert_eq!(
            format_proxy_env("powershell", Some(7890), Some(7891)).unwrap(),
            "$env:HTTP_PROXY=\"http://127.0.0.1:7890\"; $env:HTTPS_PROXY=\"http://127.0.0.1:7890\"; $env:ALL_PROXY=\"socks5://127.0.0.1:7891\""
        );
        assert_eq!(
            format_proxy_env("cmd", Some(8890), Some(8891)).unwrap(),
            "set \"HTTP_PROXY=http://127.0.0.1:8890\" && set \"HTTPS_PROXY=http://127.0.0.1:8890\" && set \"ALL_PROXY=socks5://127.0.0.1:8891\""
        );
        assert_eq!(
            format_proxy_env("bash", Some(8890), Some(8891)).unwrap(),
            "export http_proxy=http://127.0.0.1:8890 https_proxy=http://127.0.0.1:8890 all_proxy=socks5://127.0.0.1:8891"
        );
        assert!(format_proxy_env("fish", None, None).is_none());

        // Host-direct select_copy_proxy works in headless mode without setting pending.
        let mut st = MenuState::default();
        st.sync(s);
        assert!(!st.listener_ready);
        let r = st.reply();
        assert!(st.select_copy_proxy("999999", "k3-copy-ps").is_err());
        assert_eq!(
            st.select_copy_proxy(&r.revision, "k3-copy-cmd").unwrap().as_deref(),
            Some("set \"HTTP_PROXY=http://127.0.0.1:8890\" && set \"HTTPS_PROXY=http://127.0.0.1:8890\" && set \"ALL_PROXY=socks5://127.0.0.1:8891\"")
        );
        assert!(st.pending.is_none());
        assert_eq!(st.select_copy_proxy(&r.revision, "k3-proxy").unwrap(), None);
    }

    #[test]
    fn same_selection_pipeline_no_native_document_writer() {
        let front = include_str!("../../src/client/tray.ts");
        assert!(front.contains("api.select("));
        assert!(front.contains("api.mode("));
        let source = include_str!("../../src/client/useClient.ts");
        assert!(source.contains("selectGroupMember(d,group,member,unpin"));
        assert!(source.contains("await doc.select(d=>selectGroupMember"));
        assert!(source.contains("select:selectMember"));
    }
}

#[cfg(test)]
mod screenshot_export {
    #[test]
    fn k3_menu_structure() {
        let Ok(input) = std::env::var("KAT_K3_TRAY_INPUT") else {
            return;
        };
        let output = std::env::var("KAT_K3_TRAY_OUTPUT").unwrap();
        let snapshot: super::Snapshot =
            serde_json::from_slice(&std::fs::read(input).unwrap()).unwrap();
        assert!(snapshot.valid());
        std::fs::write(output, serde_json::to_vec_pretty(&snapshot.menu()).unwrap()).unwrap();
    }
}

#[cfg(test)]
mod command_acl_parity {
    use std::collections::BTreeSet;
    fn list(s: &str, start: &str, end: &str) -> BTreeSet<String> {
        s.split_once(start)
            .unwrap()
            .1
            .split_once(end)
            .unwrap()
            .0
            .split(',')
            .map(|s| s.trim().trim_matches('"').to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    }
    #[test]
    fn every_registered_command_has_manifest_and_host_acl() {
        let registered = list(include_str!("desktop.rs"), "tauri::generate_handler![", "]");
        let manifest = list(include_str!("../build.rs"), ".commands(&[", "]");
        let allowed = list(
            include_str!("../permissions/host.toml"),
            "commands.allow = [",
            "]",
        );
        assert_eq!(registered.len(), 26);
        assert_eq!(registered, manifest);
        assert_eq!(registered, allowed);
        for c in ["core_restart", "tray_sync", "lan_addresses"] {
            assert!(registered.contains(c));
        }
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/main.json")).unwrap();
        let permissions = capability["permissions"].as_array().unwrap();
        for c in [
            "host-controls",
            "core:event:allow-listen",
            "core:event:allow-unlisten",
        ] {
            assert!(permissions.iter().any(|p| p == c));
        }
        assert!(!permissions.iter().any(|p| p == "core:event:allow-emit"));
    }
}

#[cfg(test)]
mod smart_restore_tests {
    use super::*;
    #[test]
    fn smart_fixed_uses_existing_revision_and_ack_guard() {
        let mut state = MenuState::default();
        let group = Group {
            name: "S".into(),
            label: "Smart".into(),
            kind: "smart".into(),
            fixed: Some("b".into()),
            current: Some("a".into()),
            members: vec![
                Member { name: "a".into(), label: "A".into(), probe_ms: None, probe_error: false },
                Member { name: "b".into(), label: "B".into(), probe_ms: None, probe_error: false },
            ],
        };
        state.sync(Snapshot {
            ready: true,
            mode: "rule".into(),
            groups: vec![group],
            ..Default::default()
        });
        let r = state.reply();
        assert_eq!(r.nodes[6].children[0].title, "Smart：A 暂代 · 固定 B");
        assert!(r.nodes[6].children[0]
            .children
            .iter()
            .any(|n| n.id == "k3-member-0-auto"));
        assert!(state.select(&r.revision, "k3-member-0-auto").is_err());
        state.listener_ready = true;
        let d = state
            .select(&r.revision, "k3-member-0-auto")
            .unwrap()
            .unwrap();
        assert_eq!(
            d.action,
            Action::Member {
                group: "S".into(),
                member: String::new(),
                unpin: true
            }
        );
        assert!(state.select(&r.revision, "k3-member-0-1").is_err());
        state.acknowledge(&d.delivery_id).unwrap();
        assert!(state.acknowledge(&d.delivery_id).is_err());
        state.snapshot.groups[0].fixed = None;
        assert!(state.snapshot.menu()[6].children.is_empty());
    }
}

#[cfg(test)]
mod tray_destroy_headless_tests {
    use super::*;
    #[test]
    fn headless_tray_actions_work_without_main_listener_and_update_projection() {
        let mut state = MenuState::default();
        state.sync(Snapshot {
            ready: true,
            busy: false,
            mode: "rule".into(),
            system_proxy: false,
            tun: false,
            tun_phase: None,
            proxy_ready: true,
            tun_ready: true,
            groups: vec![Group {
                name: "P".into(),
                label: "Proxy".into(),
                kind: "select".into(),
                fixed: None,
                current: Some("n1".into()),
                members: vec![
                    Member { name: "n1".into(), label: "N1".into(), probe_ms: None, probe_error: false },
                    Member { name: "n2".into(), label: "N2".into(), probe_ms: None, probe_error: false },
                ],
            }],
            ..Default::default()
        });
        // Main window destroyed -> listener_ready is false.
        assert!(!state.listener_ready);
        let r = state.reply();
        // Normal select still requires listener_ready, while headless select succeeds.
        assert!(state.select(&r.revision, "k3-proxy").is_err());
        let (tok1, a) = state.select_headless(&r.revision, "k3-proxy").unwrap().unwrap();
        assert_eq!(a, Action::SystemProxy { enabled: true });
        // While headless action is in flight, busy/pending are set and concurrent clicks return CORE_BUSY.
        assert!(state.is_busy());
        assert!(state.pending.is_some());
        assert_eq!(
            state.select_headless(&r.revision, "k3-tun").unwrap_err().code,
            "CORE_BUSY"
        );
        let r_busy = state.reply();
        assert_eq!(
            state.select_headless(&r_busy.revision, "k3-tun").unwrap_err().code,
            "CORE_BUSY"
        );
        state.apply_headless_result(&a);
        state.finish_headless(&tok1);
        assert!(!state.is_busy());
        assert!(state.pending.is_none());
        assert!(state.snapshot.system_proxy);
        // Stale revision is rejected after state update.
        assert_eq!(
            state.select_headless(&r.revision, "k3-tun").unwrap_err().code,
            "TRAY_MENU_STALE"
        );
        let r2 = state.reply();
        let (tok2, a2) = state
            .select_headless(&r2.revision, "k3-mode-global")
            .unwrap()
            .unwrap();
        assert_eq!(
            a2,
            Action::Mode {
                mode: "global".into()
            }
        );
        state.apply_headless_result(&a2);
        state.finish_headless(&tok2);
        assert_eq!(state.snapshot.mode, "global");
        let r3 = state.reply();
        let (tok3, a3) = state
            .select_headless(&r3.revision, "k3-member-0-1")
            .unwrap()
            .unwrap();
        assert_eq!(
            a3,
            Action::Member {
                group: "P".into(),
                member: "n2".into(),
                unpin: false
            }
        );
        state.apply_headless_result(&a3);
        state.finish_headless(&tok3);
        assert_eq!(state.snapshot.groups[0].current.as_deref(), Some("n2"));
    }

    #[test]
    fn latency_refresh_does_not_bump_revision_while_structural_change_does() {
        let mut state = MenuState::default();
        state.listener_ready = true;
        let base = Snapshot {
            ready: true,
            busy: false,
            mode: "rule".into(),
            system_proxy: false,
            tun: false,
            tun_phase: None,
            proxy_ready: true,
            tun_ready: true,
            groups: vec![Group {
                name: "Proxy".into(),
                label: "代理".into(),
                kind: "select".into(),
                fixed: None,
                current: Some("hk".into()),
                members: vec![
                    Member { name: "hk".into(), label: "HK".into(), probe_ms: Some(45), probe_error: false },
                    Member { name: "jp".into(), label: "JP".into(), probe_ms: Some(120), probe_error: false },
                ],
            }],
            ..Default::default()
        };
        state.sync(base.clone());
        let rev0 = state.revision();
        let reply0 = state.reply();
        assert_eq!(reply0.nodes[6].children[0].children[0].detail.as_deref(), Some("45 ms"));
        assert_eq!(reply0.nodes[6].children[0].children[0].tone.as_deref(), Some("ok"));

        // Update only probe_ms and probe_error: snapshot updates, revision MUST NOT change!
        let mut latency_updated = base.clone();
        latency_updated.groups[0].members[0].probe_ms = Some(280);
        latency_updated.groups[0].members[1].probe_ms = None;
        latency_updated.groups[0].members[1].probe_error = true;
        state.sync(latency_updated.clone());
        assert_eq!(state.revision(), rev0, "pure latency update must not bump revision");
        let reply1 = state.reply();
        assert_eq!(reply1.nodes[6].children[0].children[0].detail.as_deref(), Some("280 ms"));
        assert_eq!(reply1.nodes[6].children[0].children[0].tone.as_deref(), Some("mid"));
        assert_eq!(reply1.nodes[6].children[0].children[1].detail.as_deref(), Some("超时"));
        assert_eq!(reply1.nodes[6].children[0].children[1].tone.as_deref(), Some("bad"));

        // Selecting an item with the pre-refresh revision succeeds without TRAY_MENU_STALE.
        let d = state
            .select(&reply0.revision, "k3-member-0-1")
            .expect("old revision must remain valid after pure latency refresh")
            .unwrap();
        state.acknowledge(&d.delivery_id).unwrap();

        // Removing a member IS a structural change and MUST bump revision.
        let mut removed = latency_updated.clone();
        removed.groups[0].members.pop();
        state.sync(removed.clone());
        assert!(state.revision() > rev0, "removing a node must bump revision");
        assert_eq!(
            state.select(&reply0.revision, "k3-member-0-0").unwrap_err().code,
            "TRAY_MENU_STALE"
        );

        // Changing action/checked state (e.g., mode switch) MUST bump revision.
        let rev_after_remove = state.revision();
        let mut mode_changed = removed;
        mode_changed.mode = "global".into();
        state.sync(mode_changed);
        assert!(state.revision() > rev_after_remove, "mode change must bump revision");
    }

    #[test]
    fn headless_begin_and_finish_gate_concurrent_hotkey_or_tray_calls() {
        let mut state = MenuState::default();
        let tok = state.begin_headless().expect("first begin_headless succeeds");
        assert!(state.headless_busy());
        assert!(state.is_busy());
        assert!(state.begin_headless().is_none(), "second concurrent begin_headless must be rejected");
        state.finish_headless(&tok);
        assert!(!state.headless_busy());
        assert!(state.pending.is_none());
        assert!(state.begin_headless().is_some(), "after finish_headless, next action can start");
    }
}
