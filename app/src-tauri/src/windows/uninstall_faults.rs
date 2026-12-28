//! Linux fault adapter: one subprocess per operation/recovery, real fixed-file
//! inventory, hashes, JSON, moves, and actual abrupt exit (no Rust unwinding).
//! Service and atomic registry visibility are modelled by files, not Win32.
use super::*;
use std::{env, os::unix::fs::MetadataExt, process::Command};
const ROOT: &str = r"C:\Kat";
const DIR: &str = r"C:\State";
const SID: &str = "S-1-5-21-1-2-3-4";
pub(super) const JOURNAL: &str = "install-transaction.json";
pub(super) const METADATA: &str = "kat-update-metadata.json";
pub(super) const STATUS: &str = "kat-update-status.json";
pub(super) type Pins = Vec<()>;
fn fail(stage: &str) -> bool { env::var("KAT_TEST_CRASH").unwrap_or_default() == stage }
fn cut(stage: &str) { if fail(stage) { std::process::exit(71); } }
pub(super) fn nonce() -> Result<String> { Ok("1".repeat(32)) }
pub(super) fn pin_state(dir: &Path) -> Result<Pins> { assert_eq!(dir, Path::new(DIR)); Ok(vec![]) }
pub(super) fn pin_target(j: &State, _: &Path, _: u32) -> Result<Pins> {
    if j.root != ROOT || j.sid != SID || fail("sid") { return Err(bad()); }
    Ok(vec![])
}
pub(super) fn directory_id(p: &Path) -> Result<Option<Id>> {
    if !exists(p)? { return Ok(None); }
    let m = fs::symlink_metadata(p).map_err(io)?;
    if !m.is_dir() { return Err(bad()); }
    Ok(Some((m.dev(), m.ino())))
}
pub(super) fn remove_empty(p: &Path, expected: Id) -> Result<()> {
    let Some(id) = directory_id(p)? else { return Ok(()); };
    assert_eq!(id, expected);
    if fs::read_dir(p).unwrap().next().is_none() { fs::remove_dir(p).unwrap(); cut("dir"); }
    Ok(())
}
pub(super) fn file_identity(_: &Path, f: &fs::File) -> Result<(Id, String)> {
    let m = f.metadata().map_err(io)?;
    Ok(((m.dev(), m.ino()), fingerprint(&m.mode())?))
}
pub(super) fn check_binding(p: &Path, sid: &str) -> Result<()> {
    if fs::read_to_string(p).map_err(io)? != sid { return Err(bad()); }
    Ok(())
}
pub(super) fn rename(a: &Path, b: &Path) -> Result<()> {
    if exists(b)? || fail("restore-failed") && b.ends_with("kat-desktop.exe") { return Err(bad()); }
    fs::rename(a,b).map_err(io)?;
    if a.ends_with("kat-elevate-helper.exe") { cut("first"); }
    if a.ends_with(BINDING) { cut("binding"); }
    if b.ends_with(BINDING) { cut("restore"); }
    if b.ends_with(JOURNAL) { cut("published"); }
    Ok(())
}
pub(super) fn read_doc(p: &Path) -> Result<Journal> {
    let bytes = fs::read(p).map_err(io)?;
    assert!(bytes.len() as u64 <= LIMIT);
    serde_json::from_slice(&bytes).map_err(|_| bad())
}
pub(super) fn remove_private(p: &Path) -> Result<()> {
    if exists(p)? {
        if p.ends_with(JOURNAL) { cut("clear"); }
        fs::remove_file(p).map_err(io)?;
    }
    Ok(())
}
pub(super) fn write_new(p: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(p, &bytes[..3]).unwrap(); cut("initial-torn");
    fs::write(p, bytes).map_err(io)
}
pub(super) fn replace_json(p: &Path, doc: &serde_json::Value) -> Result<()> {
    let next = p.with_file_name(format!("{JOURNAL}.next"));
    fs::write(&next, b"{").unwrap(); cut("next-torn");
    fs::write(&next, serde_json::to_vec(doc).unwrap()).unwrap(); cut("before-mark");
    fs::rename(next,p).unwrap();
    match doc["state"]["phase"].as_str().unwrap() {
        "Deleting" => cut("intent"), "Committed" => cut("committed"), _ => cut("undo-intent"),
    }
    Ok(())
}
pub(super) fn handoff(_: u32, _: u64) -> Result<()> { cut("handoff"); Ok(()) }
pub(super) fn quiet(_: &State, _: &Path, _: u32, _: u32) -> Result<()> {
    if fail("busy") { return Err(bad()); } Ok(())
}
pub(super) fn network_clear(_: &Path) -> Result<()> { Ok(()) }
pub(super) fn remove_firewall(_: &mut Option<FirewallRuleError>) { cut("firewall"); }
pub(super) struct Service;
pub(super) fn open_service(_: &State, _: &Path) -> Result<Option<Service>> {
    if fail("pending") { return Err(bad()); }
    Ok(Path::new("service").exists().then_some(Service))
}
pub(super) fn is_running(_: &Service) -> Result<bool> { Ok(fs::read("service").unwrap() == b"on") }
pub(super) fn stop(_: &Service) -> Result<()> { fs::write("service", "off").unwrap(); cut("stop"); Ok(()) }
pub(super) fn start(_: &Service) -> Result<()> { fs::write("service", "on").unwrap(); cut("restart"); Ok(()) }
pub(super) fn delete_service(_: &Service) -> Result<()> {
    if fail("delete-failed") { return Err(bad()); }
    fs::remove_file("service").unwrap(); cut("deleted"); Ok(())
}
pub(super) fn apps(_: &Path) -> Result<Option<String>> {
    if fail("foreign-apps") { return Ok(Some(fingerprint(&"other apps")?)); }
    Ok(Path::new("registry").exists().then_some(fingerprint(&"apps")?))
}
pub(super) fn registration() -> Result<Option<Record>> {
    if !Path::new("registry").exists() || fail("foreign-registry") { return Ok(None); }
    Ok(serde_json::from_slice(&fs::read("registry").unwrap()).unwrap())
}
pub(super) fn flush_registry() -> Result<()> { cut("flushed"); Ok(()) }
pub(super) fn after_remove() { cut("cleanup-first"); }
pub(super) fn stage_registry(_: &State) -> Result<()> {
    cut("apps-staged"); cut("record-staged"); if fail("stage-failed") { return Err(bad()); } Ok(())
}
pub(super) fn commit_registry(_: ()) -> Result<()> {
    fs::remove_file("registry").unwrap(); cut("registry-committed"); Ok(())
}

#[test]
fn child() {
    let Ok(action) = env::var("KAT_TEST_UNINSTALL_CHILD") else { return; };
    assert_eq!(env::current_dir().unwrap(), PathBuf::from(&action));
    assert!(env::current_dir().unwrap().starts_with(env::temp_dir()));
    let result = if env::var("KAT_TEST_MODE").unwrap() == "new" {
        let record = serde_json::from_slice(&fs::read("registry").unwrap()).unwrap();
        execute(Path::new(ROOT), Path::new(DIR), SID, 1, 2, 3, vec![], &mut None, record)
    } else { resume(Path::new(DIR), 1, 2, &mut None).map(|receipt| {
        assert_eq!(receipt, (!Path::new("registry").exists()).then(||fingerprint(&ROOT.to_ascii_lowercase()).unwrap()));
    }) };
    if result.is_err() { std::process::exit(72); }
}
struct Case(PathBuf);
impl Drop for Case { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }
impl Case {
    fn new(service: Option<&str>) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let base = env::temp_dir().join(format!("kat-uninstall-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&base).unwrap();
        let c = Case(base);
        let app = c.0.join(ROOT);
        let state = c.0.join(DIR);
        fs::create_dir_all(app.join("network")).unwrap();
        fs::create_dir_all(state.join("Runtime/network")).unwrap();
        let mut hashes = std::collections::BTreeMap::new();
        for &name in crate::installer_files::FILES {
            let file = if APP_FILES.contains(&name) { app.join(name) } else { state.join("Runtime").join(name) };
            fs::write(&file, name).unwrap();
            hashes.insert(name.to_owned(), inspect(&file, false, SID).unwrap().unwrap().hash);
        }
        let r = Record { schema: 2, root: ROOT.into(), runtime: Some(r"C:\State\Runtime".into()), sid: SID.into(), hashes: Some(hashes) };
        fs::write(c.0.join("registry"), serde_json::to_vec(&r).unwrap()).unwrap();
        if let Some(s) = service { fs::write(c.0.join("service"), s).unwrap(); }
        fs::write(state.join(BINDING), SID).unwrap();
        fs::write(app.join(METADATA), "metadata").unwrap();
        fs::write(app.join("unrelated"), "preserved").unwrap();
        c
    }
    fn run(&self, mode: &str, stage: &str, code: i32) {
        let status = Command::new(env::current_exe().unwrap()).current_dir(&self.0)
            .env("KAT_TEST_UNINSTALL_CHILD", &self.0).env("KAT_TEST_MODE", mode).env("KAT_TEST_CRASH", stage)
            .args(["--exact", "installer_update::uninstall_tx::native::child", "--nocapture"])
            .stdout(std::process::Stdio::null()).status().unwrap();
        assert_eq!(status.code(), Some(code), "{mode}/{stage}");
    }
    fn journal(&self) -> PathBuf { self.0.join(DIR).join(JOURNAL) }
    fn done(&self, rollback: bool, service: Option<&str>) {
        assert!(!self.journal().exists());
        assert!(!self.journal().with_file_name(format!("{JOURNAL}.next")).exists());
        assert_eq!(self.0.join("registry").exists(), rollback);
        assert_eq!(fs::read_to_string(self.0.join("service")).ok().as_deref(), service);
        let app = self.0.join(ROOT);
        let state = self.0.join(DIR);
        assert_eq!(fs::read_to_string(app.join("unrelated")).unwrap(), "preserved");
        assert_eq!(state.join(BINDING).exists(), rollback);
        assert_eq!(app.join(METADATA).exists(), rollback);
        for &name in crate::installer_files::FILES {
            let file = if APP_FILES.contains(&name) { app.join(name) } else { state.join("Runtime").join(name) };
            assert_eq!(fs::read_to_string(file).ok().as_deref(), rollback.then_some(name));
        }
        if !rollback { assert!(!state.join("Runtime").exists()); assert_eq!(fs::read_dir(app).unwrap().count(), 1); }
    }
}
#[test]
fn abrupt_exits_before_deletion_and_during_undo_restore_exact_preimage() {
    for at in ["published", "handoff", "stop", "first", "binding", "apps-staged", "record-staged", "next-torn", "before-mark", "intent"] {
        let c = Case::new(Some("on")); c.run("new", at, 71);
        if at == "intent" {
            for block in ["pending", "sid", "busy", "foreign-registry", "foreign-apps"] { c.run("resume", block, 72); assert!(c.journal().exists()); }
            for again in ["undo-intent", "restore", "restart", "clear"] { c.run("resume", again, 71); }
        }
        c.run("resume", "ok", 0); c.done(true, Some("on"));
    }
}
#[test]
fn confirmed_delete_and_no_service_commit_only_resume_cleanup() {
    for service in [Some("on"), None] {
        let c = Case::new(service);
        c.run("new", if service.is_some() { "deleted" } else { "committed" }, 71);
        c.run("resume", "pending", 72);
        for again in ["registry-committed", "flushed", "firewall", "cleanup-first", "dir", "clear"] { c.run("resume", again, 71); }
        c.run("resume", "ok", 0); c.done(false, None);
    }
    let c = Case::new(None); c.run("new", "before-mark", 71); c.run("resume", "ok", 0); c.done(true, None);
}
#[test]
fn ordinary_failures_and_repeated_restore_failures_retain_correct_state() {
    let running = Case::new(Some("on"));
    running.run("new", "busy", 72);
    running.done(true, Some("on"));
    for stage in ["busy", "stage-failed", "delete-failed"] {
        let c = Case::new(Some("off")); c.run("new", stage, 72); c.done(true, Some("off"));
    }
    let c = Case::new(Some("on")); c.run("new", "intent", 71); c.run("resume", "restore-failed", 72);
    assert!(c.journal().exists()); assert!(c.0.join(ROOT).join("kat-client-core.exe").exists());
    assert_eq!(fs::read_to_string(c.0.join("service")).unwrap(), "off");
    c.run("resume", "ok", 0); c.done(true, Some("on"));
}
#[test]
fn valid_initial_next_promotes_but_unexplained_service_loss_never_commits() {
    let c = Case::new(Some("on")); c.run("new", "first", 71);
    let p = c.journal();
    fs::rename(&p, p.with_file_name(format!("{JOURNAL}.next"))).unwrap();
    fs::remove_file(c.0.join("service")).unwrap();
    c.run("resume", "missing-service", 72);
    assert!(c.0.join("registry").exists());
    fs::write(c.0.join("service"), "off").unwrap();
    c.run("resume", "ok", 0); c.done(true, Some("on"));
    c.run("new", "ok", 0); c.done(false, None);
}
#[test]
fn replaced_directory_and_new_file_at_live_name_are_never_overwritten() {
    let c = Case::new(Some("on")); c.run("new", "first", 71);
    let app = c.0.join(ROOT);
    fs::rename(&app, c.0.join("original")).unwrap();
    fs::create_dir(&app).unwrap();
    c.run("resume", "replaced", 72);
    fs::remove_dir(&app).unwrap();
    fs::rename(c.0.join("original"), &app).unwrap();
    let file = app.join("kat-elevate-helper.exe");
    fs::write(&file, "unrelated").unwrap();
    c.run("resume", "collision", 72);
    assert_eq!(fs::read_to_string(&file).unwrap(), "unrelated");
    fs::remove_file(file).unwrap(); c.run("resume", "ok", 0); c.done(true, Some("on"));
}
#[test]
fn torn_first_write_is_not_evidence_and_corrupted_or_foreign_evidence_is_retained() {
    let c = Case::new(Some("on")); c.run("new", "initial-torn", 71); c.done(true, Some("on"));
    c.run("new", "first", 71);
    let p = c.journal(); let saved = fs::read(&p).unwrap();
    let mut doc: Journal = serde_json::from_slice(&saved).unwrap();
    let backup = c.0.join(doc.state.targets(Path::new(DIR))[0].backup.clone());
    doc.state.files[0].name = "../unrelated".into(); doc.checksum = fingerprint(&doc.state).unwrap();
    fs::write(&p, serde_json::to_vec(&doc).unwrap()).unwrap(); c.run("resume", "malformed", 72);
    fs::write(&p, saved).unwrap(); fs::write(&backup, "unknown").unwrap(); c.run("resume", "corrupted", 72);
    assert!(p.exists()); assert_eq!(fs::read_to_string(backup).unwrap(), "unknown");
}
