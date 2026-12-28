//! Application uninstall under InstallLock. Same protected journal as Setup/Core.
//! Names are derived, never paths supplied by a journal. Same-directory renames
//! retain the original file, identity and ACL; no recursive cleanup, even on error.
use crate::{
    error::{Error, Result}, firewall_rule::FirewallRuleError, install_location::Record,
    installer_files::{APP_FILES, LEGACY_FILES, LEGACY_RUNTIME_FILES}, installer_update::{at, rollback_errors},
};
use serde::{Deserialize, Serialize};
use std::{fs, path::{Path, PathBuf}};
#[cfg(windows)]
#[path = "uninstall_native.rs"]
mod native;
#[cfg(not(windows))]
#[path = "uninstall_faults.rs"]
mod native;
use native::*;

const NEW: &str = "install-transaction.uninstall-new";
const BINDING: &str = "binding.json";
const LIMIT: u64 = 4 * 1024 * 1024;
const CODE: &str = "INSTALL_JOURNAL";
fn bad() -> Error { Error::new(CODE, "Uninstall recovery incomplete; retain protected journal and backups") }
fn io(e: std::io::Error) -> Error { Error::io(CODE, &e) }
fn exists(p: &Path) -> Result<bool> {
    match fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io(e)),
    }
}
fn fingerprint(v: &impl Serialize) -> Result<String> {
    use sha2::{Digest, Sha256};
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(v).map_err(|_| bad())?)))
}
fn hex_string(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Serialize, Deserialize)]
enum Kind { Uninstall }
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
enum Phase { Prepared, Deleting, Committed }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal { kind: Kind, state: State, checksum: String }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u32, tx: String, phase: Phase, sid: String, root: String,
    record: Option<Record>, apps: Option<String>, running: Option<bool>,
    directories: Vec<Option<Id>>, files: Vec<Entry>,
}
type Id = (u64, u64);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry { name: String, old: Option<Stamp> }
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Stamp { id: Id, security: String, hash: String }
struct Target { name: &'static str, live: PathBuf, backup: PathBuf }

fn inspect(path: &Path, binding: bool, sid: &str) -> Result<Option<Stamp>> {
    if !exists(path)? { return Ok(None); }
    let (mut f, size) = crate::crypto_io::open_regular_readonly(path, true, CODE, CODE)?;
    let limit = if binding { 1024 * 1024 } else { 256 * 1024 * 1024 };
    if size > limit { return Err(bad()); }
    let (id, security) = file_identity(path, &f)?;
    if binding { check_binding(path, sid)?; }
    let (hash, read) = crate::crypto_io::sha256_reader(&mut f, limit, CODE, CODE)?;
    if read != size { return Err(bad()); }
    Ok(Some(Stamp { id, security, hash }))
}

impl State {
    fn split(&self) -> bool { self.record.as_ref().is_some_and(|r| r.schema == 2) }
    fn app(&self) -> &Path { Path::new(&self.root) }
    fn dirs(&self, dir: &Path) -> Vec<PathBuf> {
        let mut out = vec![dir.to_owned(), self.app().to_owned(), self.app().join("network")];
        if self.split() { out.extend([dir.join("Runtime"), dir.join("Runtime").join("network")]); }
        out
    }
    fn targets(&self, dir: &Path) -> Vec<Target> {
        let mut out = vec![];
        let mut add = |base: &Path, name: &'static str| {
            let live = base.join(name);
            let backup = live.with_file_name(format!(".kat-uninstall-{}-{}", self.tx, out.len()));
            out.push(Target { name, live, backup });
        };
        for &name in if self.split() { APP_FILES } else { LEGACY_FILES } { add(self.app(), name); }
        if self.split() { for &name in LEGACY_RUNTIME_FILES { add(&dir.join("Runtime"), name); } }
        for name in [METADATA, STATUS] { add(self.app(), name); }
        add(dir, BINDING);
        out
    }
    fn validate(&self, dir: &Path, session: u32) -> Result<Pins> {
        if self.schema != 1 || !hex_string(&self.tx, 32) || self.apps.as_ref().is_some_and(|s| !hex_string(s, 64))
            || self.running.is_none() && (self.record.is_none() || self.phase == Phase::Deleting)
        { return Err(bad()); }
        if let Some(r) = &self.record {
            crate::install_location::validate_record(r)?;
            if self.sid != r.sid || self.root != r.root { return Err(bad()); }
        }
        let pins = pin_target(self, dir, session)?;
        let dirs = self.dirs(dir);
        if self.directories.len() != dirs.len() { return Err(bad()); }
        for (i, (path, &old)) in dirs.iter().zip(&self.directories).enumerate() {
            let current = directory_id(path)?;
            if old.is_none() && i != 2 && i != 4
                || old != current && !(self.phase == Phase::Committed && i != 0 && current.is_none())
            { return Err(bad()); }
        }
        let targets = self.targets(dir);
        if targets.len() != self.files.len() { return Err(bad()); }
        for (t, f) in targets.iter().zip(&self.files) {
            if t.name != f.name { return Err(bad()); }
            if let Some(old) = &f.old {
                if !hex_string(&old.hash, 64) || !hex_string(&old.security, 64) { return Err(bad()); }
                if self.split() && ![METADATA, STATUS, BINDING].contains(&t.name)
                    && self.record.as_ref().and_then(|r| r.hashes.as_ref()).and_then(|h| h.get(t.name)) != Some(&old.hash)
                { return Err(bad()); }
            } else if self.running.is_some() && matches!(t.name, BINDING | "kat-network-service.exe") {
                return Err(bad());
            }
        }
        Ok(pins)
    }
    // Verify the entire placement before changing any one file. While reversible,
    // every original must exist exactly once. Only cleanup may have consumed it.
    fn moved(&self, dir: &Path) -> Result<Vec<Target>> {
        let mut moved = vec![];
        for (t, f) in self.targets(dir).into_iter().zip(&self.files) {
            let live = exists(&t.live)?;
            let backup = exists(&t.backup)?;
            if !live && !backup && (f.old.is_none() || self.phase == Phase::Committed) { continue; }
            if live == backup || live && self.phase != Phase::Prepared { return Err(bad()); }
            let p = if live { &t.live } else { &t.backup };
            if f.old.is_none() || inspect(p, t.name == BINDING, &self.sid)? != f.old { return Err(bad()); }
            if backup { moved.push(t); }
        }
        Ok(moved)
    }
    fn mark(&mut self, dir: &Path, phase: Phase) -> Result<()> {
        self.phase = phase;
        let state = &*self;
        let doc = serde_json::json!({"kind":Kind::Uninstall,"state":state,"checksum":fingerprint(state)?});
        replace_json(&dir.join(JOURNAL), &doc)
    }
    fn publish(self, dir: &Path) -> Result<Self> {
        let journal = dir.join(JOURNAL);
        if exists(&journal)? || exists(&dir.join(format!("{JOURNAL}.next")))? { return Err(bad()); }
        let temp = dir.join(NEW);
        remove_private(&temp)?;
        let doc = Journal { kind: Kind::Uninstall, checksum: fingerprint(&self)?, state: self };
        let bytes = serde_json::to_vec(&doc).map_err(|_| bad())?;
        if bytes.len() as u64 > LIMIT { return Err(bad()); }
        write_new(&temp, &bytes)?;
        rename(&temp, &journal)?;
        Ok(doc.state)
    }
}

// The two protected registry preimages remain in place until the commit.
// Their simultaneous absence is permissible only on the committed path.
fn check_registry(j: &State, allow_clear: bool) -> Result<bool> {
    let record = registration()?;
    let current = apps(j.app())?;
    if allow_clear && record.is_none() && current.is_none() { return Ok(true); }
    if fingerprint(&record)? != fingerprint(&j.record)? || current != j.apps { return Err(bad()); }
    Ok(false)
}

fn clear(dir: &Path) -> Result<()> {
    remove_private(&dir.join(format!("{JOURNAL}.next")))?;
    remove_private(&dir.join(JOURNAL))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(in crate::windows) fn run(
    root: &Path, runtime: &Path, dir: &Path, sid: &str, session: u32, pid: u32, stamp: u64,
    pins: Pins, fw: &mut Option<FirewallRuleError>, record: Option<Record>,
) -> Result<()> {
    if runtime != dir.join("Runtime") { return Err(bad()); }
    execute(root, dir, sid, session, pid, stamp, pins, fw, record)
}

#[allow(clippy::too_many_arguments)]
fn execute(
    root: &Path, dir: &Path, sid: &str, session: u32, pid: u32, stamp: u64,
    mut pins: Pins, fw: &mut Option<FirewallRuleError>, record: Option<Record>,
) -> Result<()> {
    pins.extend(pin_state(dir)?);
    let mut j = State {
        schema: 1, tx: nonce()?, phase: Phase::Prepared, sid: sid.into(),
        root: root.to_str().ok_or_else(bad)?.into(), record, apps: apps(root)?, running: None,
        directories: vec![], files: vec![],
    };
    let service = open_service(&j, dir)?;
    j.running = service.as_ref().map(is_running).transpose()?;
    for p in j.dirs(dir) { j.directories.push(directory_id(&p)?); }
    for t in j.targets(dir) {
        if exists(&t.backup)? { return Err(bad()); }
        j.files.push(Entry { name: t.name.into(), old: inspect(&t.live, t.name == BINDING, sid)? });
    }
    pins.extend(j.validate(dir, session)?);
    check_registry(&j, false)?;
    let mut j = j.publish(dir)?;
    // On this path the verified ordinary bridge holds the singleton through exit.
    if let Err(e) = handoff(pid, stamp) {
        clear(dir).map_err(|r| rollback_errors(&e, &r))?;
        return Err(e);
    }
    let mut step = "uninstall_stop";
    let operation = (|| {
        if let Some(s) = &service { stop(s)?; }
        quiet(&j, dir, session, pid)?;
        network_clear(dir)?;
        step = "uninstall_files";
        if !j.moved(dir)?.is_empty() { return Err(bad()); }
        for (t, f) in j.targets(dir).into_iter().zip(&j.files) {
            if t.name == BINDING { step = "uninstall_binding"; }
            if f.old.is_some() { rename(&t.live, &t.backup)?; }
        }
        step = "uninstall_registration";
        // Both exact HKLM leaves are staged before deletion. No visible/partial
        // Apps or authority write on rollback, including hard process death.
        let tx = stage_registry(&j)?;
        step = "uninstall_delete";
        if let Some(s) = &service {
            if is_running(s)? { return Err(bad()); }
            j.mark(dir, Phase::Deleting)?;
            delete_service(s)?;
        } else {
            if open_service(&j, dir)?.is_some() { return Err(bad()); }
            j.mark(dir, Phase::Committed)?;
        }
        Ok(tx)
    })();
    drop(service);
    match operation {
        Err(e) => {
            drop(pins);
            // Use the durable phase, NOT a possibly failed in-memory mark.
            if let Err(r) = resume(dir, session, pid, fw) {
                return Err(rollback_errors(&at(step, e), &r));
            }
            Err(e)
        }
        Ok(tx) => {
            // DeleteService succeeded: never compensate from here on, including
            // a failed durable mark. Pending deletion is not proven absence.
            if j.phase == Phase::Deleting { j.mark(dir, Phase::Committed)?; }
            if open_service(&j, dir)?.is_some() { return Err(bad()); }
            commit_registry(tx)?;
            finish(&j, dir, pins, fw)
        }
    }
}

#[cfg(windows)]
pub(in crate::windows) fn recover(dir: &Path, caller_session: u32, skip_pid: u32) -> Result<()> {
    let _instance = crate::windows::identity::single_instance().map_err(|_| crate::installer_update::gui_running())?;
    if let Some(receipt) = resume(dir, caller_session, skip_pid, &mut None)? {
        // A terminal outcome, never permission to proceed with installation.
        // The ordinary bridge can match its own fixed links without accepting a path.
        return Err(Error::new("UPDATE_RECOVERY_COMPLETED", &format!("removed:{receipt}")));
    }
    Ok(())
}

fn resume(dir: &Path, session: u32, skip: u32, fw: &mut Option<FirewallRuleError>) -> Result<Option<String>> {
    let mut pins = pin_state(dir)?;
    let path = dir.join(JOURNAL);
    let next = dir.join(format!("{JOURNAL}.next"));
    let promote = !exists(&path)?;
    let doc: Journal = read_doc(if promote { &next } else { &path })?;
    let mut j = doc.state;
    if fingerprint(&j)? != doc.checksum || promote && j.phase != Phase::Prepared { return Err(bad()); }
    pins.extend(j.validate(dir, session)?);
    let moved = j.moved(dir)?;
    let service = open_service(&j, dir)?;
    let commit = match (j.phase, j.running.is_some(), service.is_some()) {
        (Phase::Prepared, a, b) if a == b => false,
        (Phase::Deleting, true, true) => false,
        (Phase::Deleting, true, false) | (Phase::Committed, _, false) => true,
        _ => return Err(bad()),
    };
    let cleared = check_registry(&j, j.phase == Phase::Committed)?;
    if commit && !cleared && moved.len() != j.files.iter().filter(|f| f.old.is_some()).count() {
        return Err(bad());
    }
    // If stop succeeded but the non-destructive process check failed,
    // no files have moved. The verified preimage may restart without a
    // second process check blocking compensation. All moves still require it.
    if commit || !moved.is_empty() { quiet(&j, dir, session, skip)?; }
    if promote { rename(&next, &path)?; }
    if commit {
        network_clear(dir)?;
        if j.phase == Phase::Deleting { j.mark(dir, Phase::Committed)?; }
        if !cleared { commit_registry(stage_registry(&j)?)?; }
        let receipt = fingerprint(&j.root.to_ascii_lowercase())?;
        finish(&j, dir, pins, fw)?;
        return Ok(Some(receipt));
    }
    if j.phase == Phase::Deleting { j.mark(dir, Phase::Prepared)?; }
    if let Some(s) = &service {
        if !moved.is_empty() || j.running == Some(false) { stop(s).map_err(|e| at("recover_stop", e))?; }
    }
    if !moved.is_empty() { network_clear(dir)?; }
    // Attempt all independent renames. Never restart SYSTEM on incomplete files.
    let mut first = None;
    for t in moved.into_iter().rev() {
        if let Err(e) = rename(&t.backup, &t.live) {
            let stage = if t.name == BINDING { "recover_binding" } else { "recover_files" };
            first.get_or_insert_with(|| at(stage, e));
        }
    }
    if let Some(e) = first { return Err(e); }
    if !j.moved(dir)?.is_empty() { return Err(bad()); }
    check_registry(&j, false)?;
    if let Some(s) = &service {
        if j.running == Some(true) && !is_running(s)? { start(s).map_err(|e| at("recover_restart", e))?; }
        if Some(is_running(s)?) != j.running { return Err(bad()); }
    }
    clear(dir)?;
    Ok(None)
}

fn finish(j: &State, dir: &Path, pins: Pins, fw: &mut Option<FirewallRuleError>) -> Result<()> {
    if j.phase != Phase::Committed || !check_registry(j, true)? { return Err(bad()); }
    flush_registry()?;
    let moved = j.moved(dir)?;
    remove_firewall(fw);
    for t in moved {
        fs::remove_file(&t.backup).map_err(io)?;
        #[cfg(not(windows))]
        native::after_remove();
    }
    let _state = pin_state(dir)?;
    drop(pins);
    // Remove only empty directories of the original identity, never state itself.
    for (path, id) in j.dirs(dir).iter().zip(&j.directories).skip(1).rev() {
        if let Some(id) = id { remove_empty(path, *id)?; }
    }
    clear(dir)
}
