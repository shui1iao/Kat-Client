//! Fixed, event-specific facts only. Both IPC pages and persisted entries are
//! untrusted. Do not pass through arbitrary fields or OS error descriptions.
use crate::safe_log::LogEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsIssue {
    FirstSend, FirstSendShortWrite, ObfsHeader, ObfsInvalid, ObfsLimit,
    ObfsIncomplete, ObfsTransport, ResponseRead, ResponseNetwork,
    ResponseTruncated, ResponseShortBuffer, ResponseNoProgress,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsOrigin { Current, Underlay }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Detail {
    Stream {
        inbound: String,
        outbound: String,
        direction: String,
        io_operation: String,
        category: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        native: Option<u32>,
        #[serde(default)]
        drain: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        ss_issue: Option<SsIssue>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ss_origin: Option<SsOrigin>,
    },
    Attribution { network: String, stage: String, method: String },
    Switch {
        group_id: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        from_id: Option<u64>,
        to_id: u64,
        policy: String,
        trigger: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        before_ms: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        after_ms: Option<u32>,
    },
}

fn allowed(values: &str, v: &str) -> bool {
    values.split_ascii_whitespace().any(|known| known == v)
}

impl Detail {
    pub fn valid_for(&self, entry: &LogEntry) -> bool {
        if entry.runtime.is_some() || entry.process.is_some() || entry.tun.is_some() || entry.group.is_some() { return false; }
        match self {
            Self::Stream {inbound, outbound, direction, io_operation, category, ss_issue, ss_origin, ..} => {
                (ss_origin.is_none() || matches!(ss_issue, Some(SsIssue::ObfsInvalid | SsIssue::ObfsLimit | SsIssue::ObfsIncomplete | SsIssue::ObfsTransport)))
                && (ss_issue.is_none() || (outbound == "shadowsocks" && direction == "download" && io_operation == "read"))
                && entry.event == "failure" && entry.code.as_deref() == Some("stream_io")
                && allowed("http socks5 shadowsocks anytls trojan tun unknown", inbound)
                && allowed("direct socks5 shadowsocks anytls trojan http unknown", outbound)
                && allowed("upload download response unknown", direction)
                && allowed("read write close unknown", io_operation)
                && allowed("unknown timeout canceled eof closed dns nxdomain nodata truncated_tcp tls_certificate tls_handshake authentication_rejected authentication_integrity protocol rejected unsupported os_error busy frame_limit invalid_json read_failed write_failed owner_changed binding_failed runtime_panic runtime_fatal runtime_oom discarded", category)
            }
            Self::Attribution {network, stage, method} => {
                entry.event == "process_rule_skipped" && entry.code.is_none()
                && allowed("tcp udp unknown", network)
                && allowed("unknown canceled tuple_busy tuple_timeout owner_table owner_match owner_ambiguous open_process process_time process_alive read_image process_session recheck_table recheck http_origin query service", stage)
                && allowed("unknown windows_local linux_local tun_tuple http_origin service", method)
            }
            Self::Switch {group_id, from_id, to_id, policy, trigger, before_ms, ..} => {
                let valid_id = |v: u64| (1..(1u64 << 48)).contains(&v);
                entry.event == "group_switch" && entry.code.is_none() && valid_id(*group_id) && valid_id(*to_id)
                && from_id.is_none_or(valid_id) && (from_id.is_some() || before_ms.is_none())
                && allowed("select url-test fallback smart load-balance", policy)
                && allowed("manual initial probe passive failover reselect fixed unknown", trigger)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row { seq: u64, detail: Detail }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SsRow { seq: u64, issue: SsIssue }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SsOriginRow { seq: u64, origin: SsOrigin }

// Match only within this page, never against a cursor or another core instance.
// Old cores have no side table; old hosts still see ordinary entries.
pub fn attach(page: &Value, entries: &mut [LogEntry]) -> Result<(), ()> {
    let Some(raw) = page.get("details") else {
        return if page.get("ss_reads").is_none() && page.get("ss_origins").is_none() { Ok(()) } else { Err(()) };
    };
    let rows = raw.as_array().ok_or(())?;
    if rows.len() > entries.len() {return Err(())}
    let mut previous = 0;
    for row in rows {
        let Row{seq, detail} = Row::deserialize(row).map_err(|_| ())?;
        if seq <= previous {return Err(())}
        let i = entries.binary_search_by_key(&seq, |entry| entry.seq).map_err(|_| ())?;
        if entries[i].detail.is_some() || !detail.valid_for(&entries[i]) {return Err(())}
        if matches!(&detail, Detail::Stream { ss_issue: Some(_), .. } | Detail::Stream { ss_origin: Some(_), .. }) {return Err(())}
        entries[i].detail = Some(detail);
        previous = seq;
    }
    // Old hosts reject unknown fields in detail.stream. Accept the additional
    // issue only from a separate ordered table for the same IPC page.
    if let Some(raw) = page.get("ss_reads") {
        let extra = raw.as_array().filter(|v| v.len() <= rows.len()).ok_or(())?;
        let mut last = 0;
        for row in extra {
            let SsRow {seq, issue} = SsRow::deserialize(row).map_err(|_| ())?;
            if seq <= last {return Err(())}
            let i = entries.binary_search_by_key(&seq, |entry| entry.seq).map_err(|_| ())?;
            let Some(Detail::Stream {ss_issue, ..}) = &mut entries[i].detail else {return Err(())};
            if ss_issue.replace(issue).is_some() {return Err(())}
            if !entries[i].detail.as_ref().ok_or(())?.valid_for(&entries[i]) {return Err(())}
            last = seq;
        }
    }
    // v0.3.5 reads ss_reads with deny_unknown_fields. Only bind an origin
    // to an already attached, classified obfs error on this exact page.
    if let Some(raw) = page.get("ss_origins") {
        let reads = page.get("ss_reads").and_then(Value::as_array).ok_or(())?;
        let origins = raw.as_array().filter(|v| v.len() <= reads.len()).ok_or(())?;
        let mut last = 0;
        for row in origins {
            let SsOriginRow {seq, origin} = SsOriginRow::deserialize(row).map_err(|_| ())?;
            if seq <= last {return Err(())}
            let i = entries.binary_search_by_key(&seq, |entry| entry.seq).map_err(|_| ())?;
            let Some(Detail::Stream {ss_origin, ..}) = &mut entries[i].detail else {return Err(())};
            if ss_origin.replace(origin).is_some() {return Err(())}
            if !entries[i].detail.as_ref().ok_or(())?.valid_for(&entries[i]) {return Err(())}
            last = seq;
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPoint {
    unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    working_set_bytes: Option<u64>,
    heap_alloc: u64,
    goroutines: u64,
    gc_cycles: u64,
    active_tcp: u64,
    active_udp: u64,
    // Joined from memory_trend_detail; never accepted inside a legacy row.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    handles: Option<u64>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    go_threads: Option<u64>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    go_committed_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryDetail {
    unix_ms: u64,
    handles: Option<u64>,
    go_threads: u64,
    go_committed_bytes: u64,
}

/// Validate the whole optional table before changing any sample.
pub fn memory_trend_detail(points: &mut [MemoryPoint], raw: &Value) -> Result<(), ()> {
    let rows = raw.as_array().filter(|v| v.len() <= 288).ok_or(())?;
    let mut joined = Vec::with_capacity(rows.len());
    let mut last = 0;
    for row in rows {
        let d = MemoryDetail::deserialize(row).map_err(|_| ())?;
        if d.unix_ms <= last || [d.handles.unwrap_or(0), d.go_threads, d.go_committed_bytes]
            .iter().any(|v| *v > 9_007_199_254_740_991) {return Err(())}
        last = d.unix_ms;
        let i = points.binary_search_by_key(&d.unix_ms, |p| p.unix_ms).map_err(|_| ())?;
        joined.push((i, d));
    }
    for (i, d) in joined {
        points[i].handles = d.handles;
        points[i].go_threads = Some(d.go_threads);
        points[i].go_committed_bytes = Some(d.go_committed_bytes);
    }
    Ok(())
}

pub fn memory_trend(raw: &Value) -> Result<Vec<MemoryPoint>, ()> {
    let rows = raw.as_array().filter(|v| v.len() <= 288).ok_or(())?;
    rows.iter().map(|row| {
        let p = MemoryPoint::deserialize(row).map_err(|_| ())?;
        if p.unix_ms == 0 || [p.unix_ms, p.heap_alloc, p.goroutines, p.gc_cycles, p.active_tcp, p.active_udp,
            p.private_bytes.unwrap_or(0), p.working_set_bytes.unwrap_or(0)].iter().any(|v| *v > 9_007_199_254_740_991) {return Err(())}
        Ok(p)
    }).collect()
}

// Independent from udp_attribution: older hosts reject unknown fields there.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathTiming {
    count: u64,
    total_us: u64,
    max_us: u64,
    slow_10ms: u64,
    last_slow_unix_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpPath {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fragment_wait: Option<PathTiming>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fragment_busy: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fragment_timeout: Option<u64>,
    send_queue: PathTiming,
    reply_queue: PathTiming,
    dial_slot: PathTiming,
    egress_lock: PathTiming,
    egress_check: PathTiming,
    device_lock: PathTiming,
    batch_write: PathTiming,
    ingress_drop: u64,
    send_drop: u64,
    reply_drop: u64,
    ring_retry: u64,
    ring_drop: u64,
    owner_retry: u64,
    owner_recovered: u64,
    owner_change: u64,
    owner_retire: u64,
    mapping_open: u64,
}

impl UdpPath {
    pub fn parse(raw: &Value) -> Option<Self> {
        fn numeric(v: &Value) -> bool {
            v.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991)
        }
        if !raw.as_object()?.values().all(|v| numeric(v) || v.as_object().is_some_and(|o| o.values().all(numeric))) {
            return None;
        }
        let path = Self::deserialize(raw).ok()?;
        // Accept the original snapshot or all three values, never a partial extension.
        if path.fragment_wait.is_some() != path.fragment_busy.is_some()
            || path.fragment_wait.is_some() != path.fragment_timeout.is_some() { return None; }
        Some(path)
    }
}

/// Process-lifetime counters. No endpoint, PID, path or arbitrary text.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpAttribution {
    lookups: u64,
    cache_hits: u64,
    cache_hit_bps: u64,
    miss_total_us: u64,
    miss_max_us: u64,
    table_calls: u64,
    table_total_us: u64,
    table_max_us: u64,
    same_pid_verified: u64,
    wildcard_verified: u64,
    ambiguous: u64,
    busy: u64,
    timeouts: u64,
}

impl UdpAttribution {
    pub fn parse(raw: &Value) -> Option<Self> {
        if !raw.as_object()?.values().all(|n| n.as_u64().is_some_and(|x| x <= 9_007_199_254_740_991)) {
            return None;
        }
        let s = Self::deserialize(raw).ok()?;
        if s.cache_hits > s.lookups || s.cache_hit_bps > 10_000 { return None; }
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe_log::core_entries;
    use serde_json::json;

    #[test]
    fn udp_path_is_optional_strict_and_exported() {
        let mut d = crate::diagnostics::DiagnosticReply::new(vec![]);
        d.heap_top(&json!({}));
        assert!(serde_json::to_value(&d).unwrap().get("udp_path").is_none());
        let t = json!({"count":2,"total_us":12001,"max_us":12000,"slow_10ms":1,"last_slow_unix_ms":1798370723153u64});
        let mut stats = json!({"send_queue":t,"reply_queue":t,"dial_slot":t,"egress_lock":t,
            "egress_check":t,"device_lock":t,"batch_write":t,"ingress_drop":1,"send_drop":2,
            "reply_drop":3,"ring_retry":4,"ring_drop":5,"owner_retry":6,"owner_recovered":5,
            "owner_change":1,"owner_retire":1,"mapping_open":2});
        d.heap_top(&json!({"udp_path":stats}));
        d.bound_export();
        assert_eq!(serde_json::to_value(&d).unwrap()["udp_path"], stats);
        stats["fragment_wait"] = t;
        assert!(UdpPath::parse(&stats).is_none());
        stats["fragment_busy"] = json!(1);
        stats["fragment_timeout"] = json!(2);
        d.heap_top(&json!({"udp_path":stats}));
        d.bound_export();
        assert_eq!(serde_json::to_value(&d).unwrap()["udp_path"], stats);
        for bad in [json!("secret"), json!(null), json!(-1), json!(1u64 << 53)] {
            let mut invalid = stats.clone();
            invalid["reply_queue"]["max_us"] = bad;
            assert!(UdpPath::parse(&invalid).is_none());
        }
        stats["send_queue"]["pid"] = json!(5);
        assert!(UdpPath::parse(&stats).is_none());
    }

    #[test]
    fn udp_stats_are_optional_and_numeric_only() {
        let mut d = crate::diagnostics::DiagnosticReply::new(vec![]);
        d.heap_top(&json!({}));
        assert!(d.udp_attribution.is_none() && d.errors.is_empty());
        let mut stats = json!({"lookups":4,"cache_hits":3,"cache_hit_bps":7500,
            "miss_total_us":400,"miss_max_us":400,"table_calls":2,"table_total_us":135,
            "table_max_us":70,"same_pid_verified":1,"wildcard_verified":0,
            "ambiguous":0,"busy":0,"timeouts":0});
        d.heap_top(&json!({"udp_attribution":stats}));
        d.bound_export();
        assert_eq!(serde_json::to_value(&d).unwrap()["udp_attribution"], stats);
        stats["pid"] = json!(1);
        assert!(UdpAttribution::parse(&stats).is_none());
        stats.as_object_mut().unwrap().remove("pid");
        stats["table_calls"] = json!("secret");
        assert!(UdpAttribution::parse(&stats).is_none());
    }

    #[test]
    fn strict_page_binding_and_legacy_compatibility() {
        let mut page = json!({"entries":[
            {"seq":2,"time":"2026-12-20T15:26:34Z","level":"warn","event":"failure","code":"stream_io"},
            {"seq":3,"time":"2026-12-20T15:26:35Z","level":"info","event":"group_switch"},
            {"seq":4,"time":"2026-12-20T15:26:36Z","level":"info","event":"process_rule_skipped","rule":1,"reason":"denied","cause":"local_denied","win32":5}
        ]});
        assert!(core_entries(&page).unwrap().iter().all(|e| e.detail.is_none()));
        page["details"] = json!([
            {"seq":2,"detail":{"stream":{"inbound":"http","outbound":"direct","direction":"download","io_operation":"read","category":"os_error","native":10060}}},
            {"seq":3,"detail":{"switch":{"group_id":53,"to_id":8,"policy":"smart","trigger":"initial","after_ms":42}}},
            {"seq":4,"detail":{"attribution":{"stage":"open_process","method":"windows_local","network":"tcp"}}}
        ]);
        let mut reply = crate::diagnostics::DiagnosticReply::new(vec![]);
        reply.logs(&page);
        reply.bound_export();
        let v = serde_json::to_value(reply).unwrap();
        for i in 0..3 {
            let stored = &v["core_events"][i];
            assert_eq!(stored["seq"], page["details"][i]["seq"]);
            assert!(stored["detail"].is_object());
        }
        assert_eq!(v["core_events"][0]["detail"]["stream"]["native"], 10060);
        for pointer in ["/details/0/detail/stream/category", "/details/1/detail/switch/policy", "/details/2/detail/attribution/method"] {
            let mut bad = page.clone();
            *bad.pointer_mut(pointer).unwrap() = json!("private.example");
            assert!(core_entries(&bad).is_err());
        }
        for seq in [1, 2, 4] {
            let mut bad = page.clone();
            bad["details"][1]["seq"] = json!(seq);
            assert!(core_entries(&bad).is_err());
        }
        page["details"][1]["detail"]["switch"]["label"] = json!("private");
        assert!(core_entries(&page).is_err());
    }

    #[test]
    fn ss_read_evidence_is_closed_and_bound_to_one_download() {
        let mut page = json!({
            "entries":[{"seq":6,"time":"2026-12-22T08:43:27Z","level":"warn","event":"failure","code":"stream_io"}],
            "details":[{"seq":6,"detail":{"stream":{"inbound":"http","outbound":"shadowsocks","direction":"download","io_operation":"read","category":"os_error","native":10060}}}],
            "ss_reads":[{"seq":6,"issue":"first_send"}]
        });
        let mut reply = crate::diagnostics::DiagnosticReply::new(vec![]);
        reply.logs(&page);
        reply.bound_export();
        let v = serde_json::to_value(reply).unwrap();
        let s = &v["core_events"][0]["detail"]["stream"];
        assert_eq!(s["ss_issue"], "first_send");
        assert_eq!(s["native"], 10060);
        for (pointer, bad) in [
            ("/ss_reads/0/issue",json!("secret.example")), ("/ss_reads/0/seq",json!(7)),
            ("/details/0/detail/stream/outbound",json!("direct")),
            ("/details/0/detail/stream/direction",json!("upload")),
            ("/details/0/detail/stream/io_operation",json!("write")),
        ] {
            let mut invalid = page.clone();
            *invalid.pointer_mut(pointer).unwrap() = bad;
            assert!(core_entries(&invalid).is_err());
        }
        page["ss_reads"][0]["raw"] = json!("secret.example");
        assert!(core_entries(&page).is_err());
    }

    #[test]
    fn ss_origin_requires_matching_obfs_read_on_same_page() {
        let mut page = json!({
            "entries":[{"seq":6,"time":"2026-12-22T08:43:27Z","level":"warn","event":"failure","code":"stream_io"}],
            "details":[{"seq":6,"detail":{"stream":{"inbound":"http","outbound":"shadowsocks","direction":"download","io_operation":"read","category":"read_failed"}}}],
            "ss_reads":[{"seq":6,"issue":"obfs_incomplete"}]
        });
        let legacy = serde_json::to_value(core_entries(&page).unwrap()).unwrap();
        assert!(legacy[0]["detail"]["stream"].get("ss_origin").is_none());
        for origin in ["current", "underlay"] {
            page["ss_origins"] = json!([{"seq":6,"origin":origin}]);
            let mut reply = crate::diagnostics::DiagnosticReply::new(vec![]);
            reply.logs(&page);
            reply.bound_export();
            let value = serde_json::to_value(reply).unwrap();
            let stream = &value["core_events"][0]["detail"]["stream"];
            assert_eq!(stream["ss_origin"], origin);
            assert_eq!(stream["ss_issue"], "obfs_incomplete");
        }
        for (pointer, bad) in [
            ("/ss_origins/0/seq", json!(7)), ("/ss_origins/0/origin", json!("secret.example")),
            ("/ss_reads/0/issue", json!("response_read")), ("/ss_reads/0/issue", json!("first_send")),
            ("/ss_reads", json!([])), ("/ss_origins", json!([{"seq":6,"origin":"current","raw":"private"}])),
        ] {
            let mut invalid = page.clone();
            *invalid.pointer_mut(pointer).unwrap() = bad;
            assert!(core_entries(&invalid).is_err());
        }
        page.as_object_mut().unwrap().remove("ss_origins");
        page["details"][0]["detail"]["stream"]["ss_origin"] = json!("current");
        assert!(core_entries(&page).is_err());
    }

    #[test]
    fn trend_is_numeric_and_bounded() {
        let mut point = json!({"unix_ms":1700000000000_u64,"heap_alloc":3,"goroutines":2,"gc_cycles":1,"active_tcp":0,"active_udp":0});
        assert!(memory_trend(&json!([])).unwrap().is_empty());
        assert!(memory_trend(&Value::Array(vec![point.clone(); 288])).is_ok());
        assert!(memory_trend(&Value::Array(vec![point.clone(); 289])).is_err());
        point["target"] = json!("private");
        assert!(memory_trend(&json!([point])).is_err());
    }

    #[test]
    fn trend_detail_is_a_separate_strict_table() {
        let row = |ms: u64| json!({"unix_ms":ms,"heap_alloc":3,"goroutines":2,"gc_cycles":1,"active_tcp":0,"active_udp":0});
        let detail = |ms: u64| json!({"unix_ms":ms,"handles":1012,"go_threads":37,"go_committed_bytes":47});
        let mut points = memory_trend(&json!([row(1), row(2)])).unwrap();
        for bad in [json!([detail(3)]), json!([detail(2), detail(1)]), json!([detail(1), detail(1)]), json!({}),
            json!([{"unix_ms":1,"go_threads":1,"go_committed_bytes":1,"path":"private"}])] {
            assert!(memory_trend_detail(&mut points, &bad).is_err());
        }
        assert!(!serde_json::to_string(&points).unwrap().contains("handles"));
        memory_trend_detail(&mut points, &json!([detail(2)])).unwrap();
        let out = serde_json::to_value(&points).unwrap();
        assert!(out[0].get("handles").is_none() && out[1]["handles"] == 1012 && out[1]["go_threads"] == 37);
        let mut inline = row(1);
        inline["handles"] = json!(1);
        assert!(memory_trend(&json!([inline])).is_err());
    }
}
