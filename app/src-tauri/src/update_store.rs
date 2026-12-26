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

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("kat-update-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Store::new(dir).unwrap()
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
