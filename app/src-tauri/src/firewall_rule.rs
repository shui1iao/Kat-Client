//! Kat-owned Windows Firewall rule specification and pure reconciliation logic.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

pub const RULE_NAME: &str = "Kat Client Core UDP Inbound";
pub const TUN_TCP_RULE_NAME: &str = "Kat Client Core TUN TCP Inbound";
pub const RULE_GROUP: &str = "Kat Client";
pub const RULE_DESCRIPTION: &str = "Allow inbound UDP traffic for Kat Client Core (Full Cone NAT / EIF)";
pub const TUN_TCP_RULE_DESCRIPTION: &str = "Allow inbound local TUN System Stack TCP traffic for Kat Client Core";
pub const TUN_TCP_LOCAL_ADDRESSES: &str = "198.18.0.1,fd4b:6174::1";
pub const TUN_TCP_REMOTE_ADDRESSES: &str = "198.18.0.2,fd4b:6174::2";
pub const CORE_EXE_NAME: &str = "kat-client-core.exe";
pub const FIREWALL_ERROR_CODE: &str = "FIREWALL_RULE_FAILED";

pub const NET_FW_IP_PROTOCOL_TCP: i32 = 6;
pub const NET_FW_IP_PROTOCOL_UDP: i32 = 17;
pub const NET_FW_RULE_DIR_IN: i32 = 1;
pub const NET_FW_RULE_DIR_OUT: i32 = 2;
pub const NET_FW_ACTION_BLOCK: i32 = 0;
pub const NET_FW_ACTION_ALLOW: i32 = 1;
pub const NET_FW_PROFILE2_ALL: i32 = 0x7fff_ffff;
pub const WILDCARD: &str = "*";
pub const INTERFACE_TYPES_ALL: &str = "All";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallStage {
    TargetPath,
    ComInit,
    BstrAlloc,
    PolicyCreate,
    RulesGet,
    RulesEnum,
    RuleInspect,
    RuleConflict,
    RuleCreate,
    RuleConfigure,
    RuleAdd,
    RuleRemove,
    RuleVerify,
    ProbeBusy,
    ProbeTimeout,
    ProbeUnavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleError {
    pub code: String,
    pub stage: FirewallStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hresult: Option<i32>,
}

impl FirewallRuleError {
    pub fn new(stage: FirewallStage, hresult: Option<i32>) -> Self {
        Self {
            code: FIREWALL_ERROR_CODE.to_string(),
            stage,
            hresult,
        }
    }
}

/// Closed projection: an installer report is user-writable, so never export its strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallIssue {
    pub stage: FirewallStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hresult: Option<i32>,
}

impl From<&FirewallRuleError> for FirewallIssue {
    fn from(e: &FirewallRuleError) -> Self {
        Self { stage: e.stage, hresult: e.hresult }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallRuleState {
    Matched,
    Missing,
    Mismatch,
    Conflict,
    Unknown,
}

/// Only fixed field names may be exported, never rule values from the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMismatchField {
    Name,
    Group,
    ApplicationName,
    ServiceName,
    Protocol,
    LocalPorts,
    RemotePorts,
    LocalAddresses,
    RemoteAddresses,
    Direction,
    InterfaceTypes,
    Enabled,
    Profiles,
    Action,
}

/// A configuration observation, not a test of whether traffic is allowed.
#[derive(Debug, Serialize)]
pub struct FirewallSnapshot {
    pub udp: FirewallRuleState,
    pub tun_tcp: FirewallRuleState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_mismatch_fields: Option<Vec<FirewallMismatchField>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_tcp_mismatch_fields: Option<Vec<FirewallMismatchField>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_error: Option<FirewallIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_installer_error: Option<FirewallIssue>,
}

impl FirewallSnapshot {
    pub fn unknown(error: &FirewallRuleError) -> Self {
        Self {
            udp: FirewallRuleState::Unknown,
            tun_tcp: FirewallRuleState::Unknown,
            udp_mismatch_fields: None,
            tun_tcp_mismatch_fields: None,
            check_error: Some(error.into()),
            last_installer_error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSpec {
    pub name: String,
    pub group: String,
    pub description: String,
    pub application_name: String,
    pub service_name: Option<String>,
    pub protocol: i32,
    pub local_ports: String,
    pub remote_ports: String,
    pub local_addresses: String,
    pub remote_addresses: String,
    pub direction: i32,
    pub interface_types: String,
    pub enabled: bool,
    pub profiles: i32,
    pub action: i32,
}

fn normalize_fw_addrs(raw: &str) -> Vec<String> {
    let mut items: Vec<String> = raw
        .split(',')
        .map(|s| {
            let t = s.trim().to_ascii_lowercase();
            // Windows may return one host as a range. Parse both full endpoints
            // before handling masks so a masked range can never collapse to a host.
            if let Some((start, end)) = t.split_once('-') {
                return match (start.parse::<IpAddr>(), end.parse::<IpAddr>()) {
                    (Ok(first), Ok(last)) if first == last => first.to_string(),
                    _ => t,
                };
            }
            let (ip, mask) = t.split_once('/').unwrap_or((&t, ""));
            match ip.parse::<IpAddr>() {
                Ok(IpAddr::V4(v)) if matches!(mask, "" | "32" | "255.255.255.255") => v.to_string(),
                Ok(IpAddr::V6(v)) if matches!(mask, "" | "128") => v.to_string(),
                _ => t,
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    items.sort();
    items
}

fn addr_scope_matches(expected: &str, actual: &str) -> bool {
    if is_unrestricted(expected) {
        return is_unrestricted(actual);
    }
    normalize_fw_addrs(expected) == normalize_fw_addrs(actual)
}

impl FirewallRuleSpec {
    pub fn matches_readback(&self, actual: &Self) -> bool {
        self.readback_mismatches(actual).is_empty()
    }

    fn readback_mismatches(&self, actual: &Self) -> Vec<FirewallMismatchField> {
        use FirewallMismatchField::*;
        let mut fields = Vec::new();
        let mut check = |field, matches: bool| {
            if !matches {
                fields.push(field);
            }
        };
        check(Name, actual.name == self.name);
        check(Group, actual.group == self.group);
        check(ApplicationName, same_windows_path(&actual.application_name, &self.application_name));
        check(ServiceName, actual.service_name.as_deref().unwrap_or("").is_empty());
        check(Protocol, actual.protocol == self.protocol);
        check(LocalPorts, is_unrestricted(&actual.local_ports));
        check(RemotePorts, is_unrestricted(&actual.remote_ports));
        check(LocalAddresses, addr_scope_matches(&self.local_addresses, &actual.local_addresses));
        check(RemoteAddresses, addr_scope_matches(&self.remote_addresses, &actual.remote_addresses));
        check(Direction, actual.direction == NET_FW_RULE_DIR_IN);
        check(InterfaceTypes, actual.interface_types.eq_ignore_ascii_case(INTERFACE_TYPES_ALL));
        check(Enabled, actual.enabled);
        check(Profiles, actual.profiles == NET_FW_PROFILE2_ALL);
        check(Action, actual.action == NET_FW_ACTION_ALLOW);
        fields
    }
}

pub fn is_unrestricted(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed == WILDCARD
}

pub fn normalize_windows_path(raw: &str) -> String {
    let mut out = raw.trim().replace('/', "\\");
    while out.len() > 3 && out.ends_with('\\') {
        out.pop();
    }
    out
}

pub fn same_windows_path(a: &str, b: &str) -> bool {
    normalize_windows_path(a).eq_ignore_ascii_case(&normalize_windows_path(b))
}

pub fn expected_core_udp_rule(install_root: &Path) -> Result<FirewallRuleSpec, FirewallRuleError> {
    let root_str = normalize_windows_path(&install_root.to_string_lossy());
    if root_str.is_empty() || root_str.contains('\0') {
        return Err(FirewallRuleError::new(FirewallStage::TargetPath, None));
    }
    let app_path = format!("{root_str}\\{CORE_EXE_NAME}");
    if !app_path
        .rsplit('\\')
        .next()
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case(CORE_EXE_NAME))
    {
        return Err(FirewallRuleError::new(FirewallStage::TargetPath, None));
    }
    Ok(FirewallRuleSpec {
        name: RULE_NAME.to_string(),
        group: RULE_GROUP.to_string(),
        description: RULE_DESCRIPTION.to_string(),
        application_name: app_path,
        service_name: None,
        protocol: NET_FW_IP_PROTOCOL_UDP,
        local_ports: WILDCARD.to_string(),
        remote_ports: WILDCARD.to_string(),
        local_addresses: WILDCARD.to_string(),
        remote_addresses: WILDCARD.to_string(),
        direction: NET_FW_RULE_DIR_IN,
        interface_types: INTERFACE_TYPES_ALL.to_string(),
        enabled: true,
        profiles: NET_FW_PROFILE2_ALL,
        action: NET_FW_ACTION_ALLOW,
    })
}

pub fn expected_core_tun_tcp_rule(install_root: &Path) -> Result<FirewallRuleSpec, FirewallRuleError> {
    let mut spec = expected_core_udp_rule(install_root)?;
    spec.name = TUN_TCP_RULE_NAME.to_string();
    spec.description = TUN_TCP_RULE_DESCRIPTION.to_string();
    spec.protocol = NET_FW_IP_PROTOCOL_TCP;
    spec.local_addresses = TUN_TCP_LOCAL_ADDRESSES.to_string();
    spec.remote_addresses = TUN_TCP_REMOTE_ADDRESSES.to_string();
    Ok(spec)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsureOutcome {
    pub created: bool,
    pub updated: bool,
    pub deduplicated: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveOutcome {
    pub removed: usize,
}

#[cfg(any(windows, test))]
pub(crate) fn enum_has_rule(hr: i32, fetched: u32) -> Result<bool, FirewallRuleError> {
    match (hr, fetched) {
        (0, 1) => Ok(true),
        (1, 0) => Ok(false),
        _ => Err(FirewallRuleError::new(FirewallStage::RulesEnum, Some(hr))),
    }
}

pub trait FirewallStore {
    type RuleHandle;
    fn list_candidate_rules(&mut self) -> Result<Vec<(Self::RuleHandle, FirewallRuleSpec)>, FirewallRuleError>;
    fn update_rule(&mut self, handle: &mut Self::RuleHandle, spec: &FirewallRuleSpec) -> Result<(), FirewallRuleError>;
    fn add_rule(&mut self, spec: &FirewallRuleSpec) -> Result<(), FirewallRuleError>;
    fn remove_by_name(&mut self, name: &str) -> Result<(), FirewallRuleError>;
}

/// Compare both rules from one complete inventory. Never treat a failed enumeration as empty.
pub fn check_rules<S: FirewallStore>(store: &mut S, root: &Path) -> Result<FirewallSnapshot, FirewallRuleError> {
    use FirewallRuleState::*;
    let udp = expected_core_udp_rule(root)?;
    let tcp = expected_core_tun_tcp_rule(root)?;
    let rules = store.list_candidate_rules()?;
    let classify = |expected: &FirewallRuleSpec| {
        let mut candidates = rules.iter().filter(|(_, rule)| rule.name.eq_ignore_ascii_case(&expected.name));
        let Some((_, rule)) = candidates.next() else {
            return (Missing, None);
        };
        if rule.name != expected.name || rule.group != RULE_GROUP || candidates.next().is_some() {
            return (Conflict, None);
        }
        let fields = expected.readback_mismatches(rule);
        if fields.is_empty() { (Matched, None) } else { (Mismatch, Some(fields)) }
    };
    let (udp, udp_mismatch_fields) = classify(&udp);
    let (tun_tcp, tun_tcp_mismatch_fields) = classify(&tcp);
    Ok(FirewallSnapshot {
        udp,
        tun_tcp,
        udp_mismatch_fields,
        tun_tcp_mismatch_fields,
        check_error: None,
        last_installer_error: None,
    })
}

/// Only for the existing elevated install/update paths. Reconnect and enumerate again
/// before any retry: a failed RPC might already have committed the change.
#[cfg(any(windows, test))]
pub(crate) fn install_rules<S: FirewallStore>(
    root: &Path,
    mut open: impl FnMut() -> Result<S, FirewallRuleError>,
    pause: impl FnOnce(),
) -> Result<(), FirewallRuleError> {
    let mut attempt = || {
        let mut store = open()?;
        ensure_core_udp_inbound(&mut store, root)?;
        ensure_core_tun_tcp_inbound(&mut store, root)?;
        drop(store);
        // Inspect the actual collection, not just the object passed to INetFwRules::Add.
        let actual = check_rules(&mut open()?, root)?;
        use FirewallRuleState::*;
        match (actual.udp, actual.tun_tcp) {
            (Matched, Matched) => Ok(()),
            (Conflict, _) | (_, Conflict) => Err(FirewallRuleError::new(FirewallStage::RuleConflict, None)),
            _ => Err(FirewallRuleError::new(FirewallStage::RuleVerify, None)),
        }
    };
    let start = std::time::Instant::now();
    let first = attempt();
    if let Err(e) = &first {
        // RPC rejected/retry later, server unavailable/busy, ERROR_BUSY, ERROR_RETRY.
        // No retries for ACLs, conflicts, validation failures or already slow calls.
        if !matches!(e.stage, FirewallStage::RuleConflict | FirewallStage::TargetPath)
            && matches!(e.hresult.map(|n| n as u32),
                Some(0x80010001 | 0x8001010a | 0x800706ba | 0x800706bb | 0x800700aa | 0x800704d5))
            && start.elapsed() < std::time::Duration::from_millis(750)
        {
            pause();
            return attempt();
        }
    }
    first
}

pub fn is_kat_owned_rule(rule: &FirewallRuleSpec) -> bool {
    rule.name == RULE_NAME && rule.group == RULE_GROUP
}

fn ensure_rule_by_spec<S: FirewallStore>(
    store: &mut S,
    expected: FirewallRuleSpec,
) -> Result<EnsureOutcome, FirewallRuleError> {
    let candidates = store.list_candidate_rules()?;
    let mut owned_handles = Vec::new();
    let mut foreign_same_name = 0usize;
    for (handle, summary) in candidates {
        if summary.name.eq_ignore_ascii_case(&expected.name) {
            if summary.name == expected.name && summary.group == RULE_GROUP {
                owned_handles.push((handle, summary));
            } else {
                foreign_same_name += 1;
            }
        }
    }
    if foreign_same_name > 0 {
        return Err(FirewallRuleError::new(FirewallStage::RuleConflict, None));
    }
    match owned_handles.len() {
        0 => {
            store.add_rule(&expected)?;
            Ok(EnsureOutcome { created: true, updated: false, deduplicated: 0 })
        }
        1 => {
            let (mut handle, existing) = owned_handles.pop().unwrap();
            if expected.matches_readback(&existing) && existing.description == expected.description {
                return Ok(EnsureOutcome { created: false, updated: false, deduplicated: 0 });
            }
            store.update_rule(&mut handle, &expected)?;
            Ok(EnsureOutcome { created: false, updated: true, deduplicated: 0 })
        }
        count => {
            drop(owned_handles);
            for _ in 0..count {
                store.remove_by_name(&expected.name)?;
            }
            store.add_rule(&expected)?;
            Ok(EnsureOutcome { created: false, updated: true, deduplicated: count - 1 })
        }
    }
}

fn remove_rule_by_name<S: FirewallStore>(
    store: &mut S,
    rule_name: &str,
) -> Result<RemoveOutcome, FirewallRuleError> {
    let candidates = store.list_candidate_rules()?;
    let mut owned_count = 0usize;
    let mut foreign_same_name = 0usize;
    for (_handle, summary) in candidates {
        if summary.name.eq_ignore_ascii_case(rule_name) {
            if summary.name == rule_name && summary.group == RULE_GROUP {
                owned_count += 1;
            } else {
                foreign_same_name += 1;
            }
        }
    }
    if owned_count == 0 {
        return Ok(RemoveOutcome { removed: 0 });
    }
    if foreign_same_name > 0 {
        return Err(FirewallRuleError::new(FirewallStage::RuleConflict, None));
    }
    for _ in 0..owned_count {
        store.remove_by_name(rule_name)?;
    }
    Ok(RemoveOutcome { removed: owned_count })
}

pub fn ensure_core_udp_inbound<S: FirewallStore>(
    store: &mut S,
    install_root: &Path,
) -> Result<EnsureOutcome, FirewallRuleError> {
    ensure_rule_by_spec(store, expected_core_udp_rule(install_root)?)
}

pub fn remove_core_udp_inbound<S: FirewallStore>(
    store: &mut S,
) -> Result<RemoveOutcome, FirewallRuleError> {
    remove_rule_by_name(store, RULE_NAME)
}

pub fn ensure_core_tun_tcp_inbound<S: FirewallStore>(
    store: &mut S,
    install_root: &Path,
) -> Result<EnsureOutcome, FirewallRuleError> {
    ensure_rule_by_spec(store, expected_core_tun_tcp_rule(install_root)?)
}

pub fn remove_core_tun_tcp_inbound<S: FirewallStore>(
    store: &mut S,
) -> Result<RemoveOutcome, FirewallRuleError> {
    remove_rule_by_name(store, TUN_TCP_RULE_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_failure_is_not_empty_inventory() {
        assert_eq!(enum_has_rule(0, 1), Ok(true));
        assert_eq!(enum_has_rule(1, 0), Ok(false));
        for (hr, n) in [(-1, 0), (-1, 1), (0, 0), (1, 1), (0, 2)] {
            assert_eq!(enum_has_rule(hr, n).unwrap_err().stage, FirewallStage::RulesEnum);
        }
    }

    #[derive(Default)]
    struct FakeFirewallStore {
        rules: Vec<FirewallRuleSpec>,
        fail_stage: Option<(FirewallStage, Option<i32>)>,
        updates: usize,
        adds: usize,
        removes: usize,
    }

    impl FirewallStore for FakeFirewallStore {
        type RuleHandle = usize;

        fn list_candidate_rules(&mut self) -> Result<Vec<(Self::RuleHandle, FirewallRuleSpec)>, FirewallRuleError> {
            if let Some((
                stage @ (FirewallStage::ComInit | FirewallStage::PolicyCreate | FirewallStage::RulesGet | FirewallStage::RulesEnum),
                hr,
            )) = self.fail_stage
            {
                return Err(FirewallRuleError::new(stage, hr));
            }
            Ok(self.rules.iter().cloned().enumerate().collect())
        }

        fn update_rule(&mut self, handle: &mut Self::RuleHandle, spec: &FirewallRuleSpec) -> Result<(), FirewallRuleError> {
            if let Some((stage @ (FirewallStage::RuleConfigure | FirewallStage::RuleVerify), hr)) = self.fail_stage {
                return Err(FirewallRuleError::new(stage, hr));
            }
            let slot = self
                .rules
                .get_mut(*handle)
                .ok_or_else(|| FirewallRuleError::new(FirewallStage::RuleConfigure, None))?;
            *slot = spec.clone();
            self.updates += 1;
            Ok(())
        }

        fn add_rule(&mut self, spec: &FirewallRuleSpec) -> Result<(), FirewallRuleError> {
            if let Some((
                stage @ (FirewallStage::RuleCreate | FirewallStage::RuleConfigure | FirewallStage::RuleAdd | FirewallStage::RuleVerify),
                hr,
            )) = self.fail_stage
            {
                return Err(FirewallRuleError::new(stage, hr));
            }
            self.rules.push(spec.clone());
            self.adds += 1;
            Ok(())
        }

        fn remove_by_name(&mut self, name: &str) -> Result<(), FirewallRuleError> {
            if let Some((stage @ FirewallStage::RuleRemove, hr)) = self.fail_stage {
                return Err(FirewallRuleError::new(stage, hr));
            }
            let pos = self
                .rules
                .iter()
                .position(|r| r.name == name)
                .ok_or_else(|| FirewallRuleError::new(FirewallStage::RuleRemove, Some(-2147024894)))?;
            self.rules.remove(pos);
            self.removes += 1;
            Ok(())
        }
    }

    #[test]
    fn windows_single_host_ranges_match_without_rewriting_tun_tcp() {
        let root = Path::new(r"C:\Kat");
        let expected = expected_core_tun_tcp_rule(root).unwrap();
        let mut actual = expected.clone();
        actual.local_addresses = "198.18.0.1/255.255.255.255,fd4b:6174::1-fd4b:6174::1".into();
        actual.remote_addresses = "198.18.0.2/255.255.255.255,fd4b:6174::2-fd4b:6174::2".into();
        assert!(expected.matches_readback(&actual));
        let mut store = FakeFirewallStore::default();
        store.rules = vec![expected_core_udp_rule(root).unwrap(), actual];
        let snapshot = check_rules(&mut store, root).unwrap();
        assert_eq!(serde_json::to_value(snapshot).unwrap(), serde_json::json!({
            "udp": "matched", "tun_tcp": "matched"
        }));
        let outcome = ensure_core_tun_tcp_inbound(&mut store, root).unwrap();
        assert_eq!(outcome, EnsureOutcome { created: false, updated: false, deduplicated: 0 });
        assert_eq!((store.adds, store.updates, store.removes), (0, 0, 0));

        store.rules[1].local_addresses = "FD4B:6174::1-fd4b:6174:0:0:0:0:0:1,198.18.0.1-198.18.0.1".into();
        assert!(expected.matches_readback(&store.rules[1]));
    }

    #[test]
    fn tun_tcp_rejects_non_host_malformed_and_masked_ranges() {
        let expected = expected_core_tun_tcp_rule(Path::new(r"C:\Kat")).unwrap();
        let mut actual = expected.clone();
        for scope in [
            "198.18.0.1-198.18.0.2,fd4b:6174::1",
            "198.18.0.1,fd4b:6174::1-fd4b:6174::2",
            "198.18.0.1,fd4b:6174::2-fd4b:6174::2",
            "198.18.0.1-::ffff:198.18.0.1,fd4b:6174::1",
            "198.18.0.1,fd4b:6174::1-",
            "198.18.0.1,-fd4b:6174::1",
            "198.18.0.1,fd4b:6174::1--fd4b:6174::1",
            "198.18.0.1,fd4b:6174::1-invalid",
            "198.18.0.1/32-198.18.0.1,fd4b:6174::1",
            "198.18.0.1-198.18.0.1/255.255.255.255,fd4b:6174::1",
            "198.18.0.1,fd4b:6174::1-fd4b:6174::1/128",
            "198.18.0.1/24,fd4b:6174::1",
            "198.18.0.1,fd4b:6174::1/64",
            "*",
        ] {
            actual.local_addresses = scope.into();
            assert!(!expected.matches_readback(&actual), "unexpected match: {scope}");
        }
    }

    #[test]
    fn read_only_check_requires_exact_unique_rules_and_keeps_history_separate() {
        use FirewallRuleState::*;
        let root = Path::new(r"C:\PrivateInstallPath");
        let udp = expected_core_udp_rule(root).unwrap();
        let tcp = expected_core_tun_tcp_rule(root).unwrap();
        let mut store = FakeFirewallStore::default();
        let check = |s: &mut FakeFirewallStore| {
            let snapshot = check_rules(s, root).unwrap();
            assert_eq!(snapshot.udp_mismatch_fields.is_some(), snapshot.udp == Mismatch);
            assert_eq!(snapshot.tun_tcp_mismatch_fields.is_some(), snapshot.tun_tcp == Mismatch);
            (snapshot.udp, snapshot.tun_tcp)
        };
        assert_eq!(check(&mut store), (Missing, Missing));
        store.rules = vec![udp.clone(), tcp.clone()];
        store.rules[1].local_addresses = "fd4b:6174:0:0:0:0:0:1/128,198.18.0.1/32".into();
        assert_eq!(check(&mut store), (Matched, Matched));
        store.rules[1].remote_addresses = "198.18.0.2,fd4b:6174::2/32".into();
        store.rules[0].application_name = r"D:\Other\kat-client-core.exe".into();
        store.rules[0].service_name = Some("PrivateService".into());
        store.rules[1].local_addresses = "198.18.0.1,fd4b:6174::1-fd4b:6174::2".into();
        let snapshot = check_rules(&mut store, root).unwrap();
        assert_eq!(serde_json::to_value(snapshot).unwrap(), serde_json::json!({
            "udp": "mismatch",
            "tun_tcp": "mismatch",
            "udp_mismatch_fields": ["application_name", "service_name"],
            "tun_tcp_mismatch_fields": ["local_addresses", "remote_addresses"]
        }));
        store.rules = vec![udp.clone(), udp, tcp];
        store.rules[2].group = "PrivateGroup".into();
        assert_eq!(check(&mut store), (Conflict, Conflict));
        assert_eq!((store.adds, store.updates, store.removes), (0, 0, 0));
        store.fail_stage = Some((FirewallStage::RulesEnum, Some(-1)));
        let e = check_rules(&mut store, root).unwrap_err();
        let mut snapshot = FirewallSnapshot::unknown(&e);
        assert_eq!((snapshot.udp, snapshot.tun_tcp), (Unknown, Unknown));
        let old = FirewallRuleError { code: "PrivateText".into(), stage: FirewallStage::RuleAdd, hresult: Some(-2) };
        snapshot.last_installer_error = Some((&old).into());
        let v = serde_json::to_value(snapshot).unwrap();
        assert!(v.get("udp_mismatch_fields").is_none());
        assert!(v.get("tun_tcp_mismatch_fields").is_none());
        assert_eq!(v["check_error"]["stage"], "rules_enum");
        assert_eq!(v["last_installer_error"]["hresult"], -2);
        assert!(!v.to_string().contains("Private"));
    }

    #[test]
    fn install_retries_only_transient_failures_once_and_verifies_new_inventory() {
        let root = Path::new(r"C:\Kat");
        let busy = FirewallRuleError::new(FirewallStage::RulesGet, Some(0x800706bbu32 as i32));
        let mut opens = 0;
        let mut pauses = 0;
        install_rules(root, || {
            opens += 1;
            if opens == 1 { return Err(busy.clone()); }
            let mut store = FakeFirewallStore::default();
            if opens == 3 {
                store.rules = vec![expected_core_udp_rule(root)?, expected_core_tun_tcp_rule(root)?];
            }
            Ok(store)
        }, || pauses += 1).unwrap();
        assert_eq!((opens, pauses), (3, 1));
        for (error, attempts) in [
            (busy, 2),
            (FirewallRuleError::new(FirewallStage::RuleAdd, Some(-2147024891)), 1),
            (FirewallRuleError::new(FirewallStage::RuleConflict, None), 1),
        ] {
            let mut calls = 0;
            let result = install_rules::<FakeFirewallStore>(root, || { calls += 1; Err(error.clone()) }, || {});
            assert_eq!(result, Err(error));
            assert_eq!(calls, attempts);
        }
        // The write object's success is insufficient if a new inventory is still empty.
        let result = install_rules(root, || Ok(FakeFirewallStore::default()), || panic!("not transient"));
        assert_eq!(result.unwrap_err().stage, FirewallStage::RuleVerify);
    }

    #[test]
    fn rule_spec_constructs_exact_inbound_udp_and_tun_tcp_rules() {
        let root = Path::new(r"C:\Program Files\Kat Client");
        let spec = expected_core_udp_rule(root).unwrap();
        assert_eq!(spec.name, RULE_NAME);
        assert_eq!(spec.group, RULE_GROUP);
        assert_eq!(spec.application_name, r"C:\Program Files\Kat Client\kat-client-core.exe");
        assert_eq!(spec.service_name, None);
        assert_eq!(spec.protocol, NET_FW_IP_PROTOCOL_UDP);
        assert_eq!(spec.direction, NET_FW_RULE_DIR_IN);
        assert_eq!(spec.action, NET_FW_ACTION_ALLOW);
        assert!(spec.matches_readback(&spec));

        let tcp = expected_core_tun_tcp_rule(root).unwrap();
        assert_eq!(tcp.name, TUN_TCP_RULE_NAME);
        assert_eq!(tcp.protocol, NET_FW_IP_PROTOCOL_TCP);
        assert_eq!(tcp.local_addresses, TUN_TCP_LOCAL_ADDRESSES);
        assert_eq!(tcp.remote_addresses, TUN_TCP_REMOTE_ADDRESSES);
        assert!(tcp.matches_readback(&tcp));
        assert!(expected_core_udp_rule(Path::new("")).is_err());
    }

    #[test]
    fn idempotent_update_reconciles_changed_path_and_drifted_fields_without_duplicating() {
        let mut store = FakeFirewallStore::default();
        let foreign_other = FirewallRuleSpec {
            name: "Windows Remote Desktop".into(),
            group: "Remote Desktop".into(),
            description: "Built-in".into(),
            application_name: r"C:\Windows\System32\svchost.exe".into(),
            service_name: Some("TermService".into()),
            protocol: NET_FW_IP_PROTOCOL_TCP,
            local_ports: "3389".into(),
            remote_ports: "*".into(),
            local_addresses: "*".into(),
            remote_addresses: "*".into(),
            direction: NET_FW_RULE_DIR_IN,
            interface_types: "All".into(),
            enabled: true,
            profiles: NET_FW_PROFILE2_ALL,
            action: NET_FW_ACTION_ALLOW,
        };
        store.rules.push(foreign_other.clone());

        let out1 = ensure_core_udp_inbound(&mut store, Path::new(r"C:\Program Files\Kat Client")).unwrap();
        assert_eq!(out1, EnsureOutcome { created: true, updated: false, deduplicated: 0 });
        let out2 = ensure_core_udp_inbound(&mut store, Path::new(r"C:\Program Files\Kat Client\")).unwrap();
        assert_eq!(out2, EnsureOutcome { created: false, updated: false, deduplicated: 0 });

        store.rules[1].protocol = NET_FW_IP_PROTOCOL_TCP;
        store.rules[1].enabled = false;
        let out3 = ensure_core_udp_inbound(&mut store, Path::new(r"D:\tool\Kat")).unwrap();
        assert_eq!(out3, EnsureOutcome { created: false, updated: true, deduplicated: 0 });
        assert_eq!(store.rules[1], expected_core_udp_rule(Path::new(r"D:\tool\Kat")).unwrap());

        store.rules.push(store.rules[1].clone());
        let out4 = ensure_core_udp_inbound(&mut store, Path::new(r"D:\tool\Kat")).unwrap();
        assert_eq!(out4, EnsureOutcome { created: false, updated: true, deduplicated: 1 });
        assert_eq!(store.rules.len(), 2);

        let tcp1 = ensure_core_tun_tcp_inbound(&mut store, Path::new(r"D:\tool\Kat")).unwrap();
        assert_eq!(tcp1, EnsureOutcome { created: true, updated: false, deduplicated: 0 });
        assert_eq!(remove_core_tun_tcp_inbound(&mut store).unwrap(), RemoveOutcome { removed: 1 });
    }

    #[test]
    fn uninstall_and_conflict_preserve_foreign_rules() {
        let mut store = FakeFirewallStore::default();
        let foreign_same_name = FirewallRuleSpec {
            name: RULE_NAME.into(),
            group: "Foreign Security Product".into(),
            description: "Not owned by Kat".into(),
            application_name: r"C:\Foreign\app.exe".into(),
            service_name: None,
            protocol: NET_FW_IP_PROTOCOL_TCP,
            local_ports: "443".into(),
            remote_ports: "*".into(),
            local_addresses: "*".into(),
            remote_addresses: "*".into(),
            direction: NET_FW_RULE_DIR_IN,
            interface_types: "All".into(),
            enabled: true,
            profiles: NET_FW_PROFILE2_ALL,
            action: NET_FW_ACTION_ALLOW,
        };
        store.rules.push(foreign_same_name.clone());
        let err = ensure_core_udp_inbound(&mut store, Path::new(r"C:\Program Files\Kat Client")).unwrap_err();
        assert_eq!(err.code, FIREWALL_ERROR_CODE);
        assert_eq!(err.stage, FirewallStage::RuleConflict);
        assert_eq!(remove_core_udp_inbound(&mut store).unwrap(), RemoveOutcome { removed: 0 });
        assert_eq!(store.rules, vec![foreign_same_name]);
    }
}
