//! Normal-user update preferences and disposable discovery results. Never used
//! for installation identity, transaction recovery or authorizing an offer.
use crate::{error::Result, update_manifest::UpdateKind, user_store::Store};
use serde::{Deserialize, Serialize};

const SETTINGS: &str = "software-updates.json";
const CACHE: &str = "software-update-cache.json";
const LIMIT: usize = 65536;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CachedCheck {
    pub kind: UpdateKind,
    pub phase: String,
    pub latest: Option<String>,
    #[serde(default)]
    pub message: String,
    pub notes: Option<String>,
    pub release_id: Option<u64>,
    pub release_tag: Option<String>,
    pub manifest_json: Option<String>,
    pub signature_hex: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Saved {
    pub auto_check: bool,
    pub last_check: u64,
    pub notified: Vec<String>,
    pub icon_refreshed_version: String,
    // A damaged legacy file may have held an opt-out. Do not turn checks on
    // or overwrite it from startup housekeeping without an explicit choice.
    #[serde(skip)]
    pub unreadable: bool,
}

impl Saved {
    pub fn load(store: &Store) -> (Self, Vec<CachedCheck>) {
        let mut legacy = None;
        let saved = match store.load::<serde_json::Value>(SETTINGS, LIMIT) {
            Ok(None) => Self {
                auto_check: true,
                ..Self::default()
            },
            Ok(Some(serde_json::Value::Object(mut fields))) => {
                // The old combined format remains readable even if a row has
                // unknown fields, a wrong type or an unsupported kind.
                legacy = fields.remove("cached_rows");
                let choice = fields.get("auto_check").map_or(Some(true), |v| v.as_bool());
                let mut saved: Self = serde_json::from_value(fields.into()).unwrap_or_default();
                saved.auto_check = choice.unwrap_or(false);
                saved.unreadable = choice.is_none();
                saved.notified.retain(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                saved.notified.truncate(32);
                if saved.icon_refreshed_version.len() > 128 {
                    saved.icon_refreshed_version.clear();
                }
                saved
            }
            _ => Self {
                unreadable: true,
                ..Self::default()
            },
        };
        let rows = match legacy {
            Some(v) => serde_json::from_value(v).ok(),
            None => store.load(CACHE, LIMIT).ok().flatten(),
        };
        (saved, rows.unwrap_or_default())
    }

    pub fn save_choice(&mut self, store: &Store, auto_check: bool, rows: Vec<CachedCheck>) -> Result<()> {
        let mut candidate = self.clone();
        candidate.auto_check = auto_check;
        candidate.unreadable = false;
        candidate.save(store, rows)?;
        *self = candidate;
        Ok(())
    }

    pub fn save(&self, store: &Store, mut rows: Vec<CachedCheck>) -> Result<()> {
        if !self.unreadable {
            store.save(SETTINGS, self, LIMIT)?;
        }
        // Measure escaped JSON bytes, not characters. Shed notes before offers,
        // and omit an oversized row rather than modifying signed bytes.
        // A missing/locked cache must not prevent a preference change. Every
        // subsequently loaded offer still requires exact-byte re-verification.
        if store.save(CACHE, &rows, LIMIT).is_err_and(|e| e.code == "FILE_LIMIT") {
            for row in &mut rows {
                row.notes = None;
            }
            let mut remaining = LIMIT - 2; // array delimiters
            rows.retain(|row| {
                let size = serde_json::to_vec(row).map_or(usize::MAX, |bytes| bytes.len());
                if size > remaining {
                    return false;
                }
                remaining = remaining.saturating_sub(size + 1);
                true
            });
            let _ = store.save(CACHE, &rows, LIMIT);
        }
        Ok(())
    }
}

// User intent only. A marker can suppress startup, never authorize installation.
pub(crate) mod resume {
    use super::*;
    use crate::update_handoff_protocol::valid_tx;
    const FILE: &str = "update-resume.json";
    pub type Bridge = (u32, u64); // verified ordinary bridge PID and creation time
    pub type CoreHandoff = (String, Bridge);

    #[derive(Serialize, Deserialize)]
    struct Marker {
        schema: u32,
        at: u64,
        core_running: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        tx: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bridge: Option<Bridge>,
    }

    impl Marker {
        fn fresh_stop(&self, now: u64) -> bool {
            !self.core_running && now.checked_sub(self.at).is_some_and(|age| age <= 86400)
        }
        fn belongs_to(&self, tx: &str) -> bool {
            self.schema == 2 && valid_tx(tx) && self.tx.as_deref() == Some(tx)
        }
    }

    pub fn save(store: &Store, now: u64, core_running: bool, core: Option<CoreHandoff>) -> Result<()> {
        let (tx, bridge) = core.unzip();
        let schema = if tx.is_some() { 2 } else { 1 };
        store.save(FILE, &Marker { schema, at: now, core_running, tx, bridge }, 1024)
    }

    // While health is unconfirmed, cancellation and failed confirmation must not
    // consume a stopped intent. After rollback the protected status is gone: only
    // the exact bridge that negotiated the handoff may carry it through once.
    pub fn keep_stopped(
        store: &Store, now: u64, parent: Option<Bridge>,
        pending: impl FnOnce() -> Result<Option<(String, String, String)>>,
    ) -> Result<bool> {
        let Some(raw) = store.load::<serde_json::Value>(FILE, 1024)? else { return Ok(false); };
        let Ok(m) = serde_json::from_value::<Marker>(raw) else {
            store.remove(FILE)?;
            return Ok(false);
        };
        let keep = if !m.fresh_stop(now) {
            false
        } else if m.schema == 1 && m.tx.is_none() && m.bridge.is_none() {
            // Legacy/full-package markers are one-shot and never bind to a core tx.
            !pending()?.is_some_and(|(kind, _, _)| kind == "core")
        } else if m.schema == 2 && m.bridge.is_some() {
            match pending()? {
                Some((kind, tx, phase)) if kind == "core" && m.belongs_to(&tx) => {
                    if phase != "prepared" { return Ok(true); }
                    true // original handoff aborted before replacement
                }
                Some(_) => false,
                None => m.tx.as_deref().is_some_and(valid_tx) && parent == m.bridge,
            }
        } else { false };
        store.remove(FILE)?;
        Ok(keep)
    }

    pub fn bind_rollback(store: &Store, now: u64, tx: &str, bridge: Bridge) -> Result<()> {
        if let Some(mut m) = store.load::<Marker>(FILE, 1024)? {
            if m.belongs_to(tx) && m.fresh_stop(now) {
                m.bridge = Some(bridge);
                store.save(FILE, &m, 1024)?;
            }
        }
        Ok(())
    }

    // Only called by explicit controls after a successful start, while the
    // host control lock excludes a new handoff. Automatic startup must never
    // consume the pre-update intent during an unconfirmed health check.
    pub fn explicit_start(store: &Store) -> Result<()> {
        if let Some(marker) = store.load::<Marker>(FILE, 1024)? {
            if !marker.core_running && marker.schema == 2 && marker.tx.as_deref().is_some_and(valid_tx) {
                store.remove(FILE)?;
            }
        }
        Ok(())
    }

    pub fn confirmed(store: &Store, tx: &str) -> Result<()> {
        if store.load::<Marker>(FILE, 1024)?.is_some_and(|m| m.belongs_to(tx)) {
            store.remove(FILE)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("kat-update-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Store::new(dir).unwrap()
    }

    #[test]
    fn stopped_core_survives_health_retry_and_only_the_verified_rollback_reopen() {
        let s = fixture("resume-rollback");
        let tx = "a".repeat(32);
        let awaiting = || Ok(Some(("core".into(), tx.clone(), "awaiting_health".into())));
        resume::save(&s, 100, false, Some((tx.clone(), (10, 101)))).unwrap();
        assert!(resume::keep_stopped(&s, 101, Some((10, 101)), awaiting).unwrap());
        // Refused UAC: no rollback handoff, same transaction on a later startup.
        assert!(resume::keep_stopped(&s, 102, None, awaiting).unwrap());
        resume::bind_rollback(&s, 103, &tx, (11, 102)).unwrap();
        // Failed ACK / local recovery, then a fresh rollback handoff.
        assert!(resume::keep_stopped(&s, 104, Some((11, 102)), awaiting).unwrap());
        resume::bind_rollback(&s, 105, &tx, (12, 103)).unwrap();
        assert!(resume::keep_stopped(&s, 106, Some((12, 103)), || Ok(None)).unwrap());
        assert!(!resume::keep_stopped(&s, 107, Some((12, 103)), || Ok(None)).unwrap());
        std::fs::remove_dir_all(s.path()).unwrap();
    }

    #[test]
    fn explicit_restart_supersedes_stop_after_declined_core_confirmation() {
        let s = fixture("resume-explicit");
        let tx = "d".repeat(32);
        let pending = || Ok(Some(("core".into(), tx.clone(), "awaiting_health".into())));
        resume::save(&s, 100, false, Some((tx.clone(), (12, 123)))).unwrap();
        assert!(resume::keep_stopped(&s, 101, None, pending).unwrap());
        resume::explicit_start(&s).unwrap();
        assert!(!resume::keep_stopped(&s, 102, None, pending).unwrap());
        resume::bind_rollback(&s, 103, &tx, (13, 124)).unwrap();
        assert!(!resume::keep_stopped(&s, 104, Some((13, 124)), || Ok(None)).unwrap());
        resume::save(&s, 105, false, None).unwrap();
        resume::explicit_start(&s).unwrap();
        assert!(resume::keep_stopped(&s, 106, None, || Ok(None)).unwrap());
        std::fs::remove_dir_all(s.path()).unwrap();
    }

    #[test]
    fn confirmed_running_and_stale_resume_markers_never_suppress_other_launches() {
        let s = fixture("resume-stale");
        let tx = "b".repeat(32);
        let save = |running| resume::save(&s, 100, running, Some((tx.clone(), (20, 201)))).unwrap();
        let awaiting = || Ok(Some(("core".into(), tx.clone(), "awaiting_health".into())));
        save(false);
        resume::confirmed(&s, &"c".repeat(32)).unwrap();
        assert!(resume::keep_stopped(&s, 101, None, awaiting).unwrap());
        resume::confirmed(&s, &tx).unwrap();
        assert!(!resume::keep_stopped(&s, 102, None, awaiting).unwrap());
        save(true);
        assert!(!resume::keep_stopped(&s, 101, None, awaiting).unwrap());
        for (time, parent) in [(99, Some((20, 201))), (86501, Some((20, 201))), (101, None), (101, Some((20, 202)))] {
            save(false);
            assert!(!resume::keep_stopped(&s, time, parent, || Ok(None)).unwrap());
        }
        save(false);
        assert!(!resume::keep_stopped(&s, 101, Some((20, 201)), || {
            Ok(Some(("core".into(), "d".repeat(32), "awaiting_health".into())))
        }).unwrap());
        save(false);
        assert!(resume::keep_stopped(&s, 101, Some((20, 201)), || Ok(None)).unwrap());
        save(false);
        assert!(resume::keep_stopped(&s, 101, None, || Ok(Some(("core".into(), tx.clone(), "prepared".into())))).unwrap());
        assert!(!resume::keep_stopped(&s, 102, None, awaiting).unwrap());
        resume::save(&s, 100, false, None).unwrap();
        assert!(resume::keep_stopped(&s, 101, None, || Ok(None)).unwrap());
        assert!(!resume::keep_stopped(&s, 102, None, || Ok(None)).unwrap());
        std::fs::remove_dir_all(s.path()).unwrap();
    }

    #[test]
    fn failed_explicit_choice_preserves_memory_and_unreadable_guard_until_commit() {
        let store = fixture("choice");
        let path = store.path().join(SETTINGS);
        std::fs::create_dir(&path).unwrap(); // Reject replacement on both Windows and Unix.
        let (mut saved, _) = Saved::load(&store);
        assert!(saved.unreadable && !saved.auto_check);
        assert!(saved.save_choice(&store, true, vec![]).is_err());
        assert!(saved.unreadable && !saved.auto_check);
        std::fs::remove_dir(&path).unwrap();
        saved.last_check = 23;
        saved.save(&store, vec![]).unwrap();
        assert!(!path.exists()); // Housekeeping cannot commit a failed opt-in.
        saved.save_choice(&store, true, vec![]).unwrap();
        assert!(!saved.unreadable && saved.auto_check);
        let (loaded, _) = Saved::load(&store);
        assert!(loaded.auto_check && !loaded.unreadable);
        assert_eq!(loaded.last_check, 23);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(saved.save_choice(&store, false, vec![]).is_err());
        assert!(saved.auto_check && !saved.unreadable);
        std::fs::remove_dir_all(store.path()).unwrap();
    }

    #[test]
    fn bad_rows_do_not_reset_opt_out_or_block_startup() {
        let store = fixture("invalid");
        assert!(Saved::load(&store).0.auto_check);
        store.write(SETTINGS, br#"{"auto_check":false,"last_check":15,"notified":[],"cached_rows":[{"kind":3}]}"#, LIMIT).unwrap();
        let (saved, rows) = Saved::load(&store);
        assert!(!saved.auto_check && rows.is_empty());
        assert_eq!(saved.last_check, 15);
        saved.save(&store, rows).unwrap();
        for bytes in [b"[".to_vec(), vec![b'a'; LIMIT + 1]] {
            store.write(CACHE, &bytes, LIMIT + 1).unwrap();
            let (loaded, rows) = Saved::load(&store);
            assert!(!loaded.auto_check && rows.is_empty());
            assert_eq!(loaded.last_check, 15);
        }
        store.write(SETTINGS, b"{", LIMIT).unwrap();
        let (saved, rows) = Saved::load(&store);
        assert!(!saved.auto_check && saved.unreadable);
        saved.save(&store, rows).unwrap();
        assert_eq!(store.read(SETTINGS, LIMIT).unwrap().unwrap(), b"{");
        std::fs::remove_dir_all(store.path()).unwrap();
    }

    #[test]
    fn legacy_migration_budgets_escaped_notes_and_never_truncates_a_manifest() {
        let store = fixture("budget");
        let manifest = "{\n  \"schema\": 1\n}";
        let old = serde_json::json!({"auto_check":false,"cached_rows":[
            {"kind":"client","phase":"available","manifest_json":manifest,"signature_hex":"abc"},
            {"kind":"core","phase":"available","manifest_json":manifest}
        ]});
        store.save(SETTINGS, &old, LIMIT).unwrap();
        let (saved, mut rows) = Saved::load(&store);
        for row in &mut rows {
            row.notes = Some("\u{1}".repeat(16384));
        }
        saved.save(&store, rows).unwrap();
        let (saved, mut rows) = Saved::load(&store);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.notes.is_none() && r.manifest_json.as_deref() == Some(manifest)));
        assert_eq!(rows[0].signature_hex.as_deref(), Some("abc"));
        rows[0].manifest_json = Some("\"".repeat(LIMIT));
        saved.save(&store, rows).unwrap();
        let (saved, rows) = Saved::load(&store);
        assert!(!saved.auto_check);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, UpdateKind::Core);
        std::fs::remove_dir_all(store.path()).unwrap();
    }
}
