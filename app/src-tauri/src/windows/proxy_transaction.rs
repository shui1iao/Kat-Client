pub fn journal_path()->Result<PathBuf>{Ok(identity::workspace()?.join("system-proxy-journal.json"))}
// A TUN stop may outlive both the command and the first fallback attempt.
// Even with no Kat journal, a later per-connection change belongs to someone else.
type Snapshot = Vec<(Option<String>, ProxyValue)>;
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct FallbackGuard {
    expected: Snapshot,
    // Proof of an exact, complete Kat installation at capture time. Never
    // infer this from the server name, a saved preference or a later query.
    owned_original: Option<Snapshot>,
}
impl FallbackGuard {
    pub(super) fn was_owned(&self) -> bool { self.owned_original.is_some() }
}
fn snapshot_locked() -> Result<Snapshot> {
    connections()?.into_iter().map(|c| Ok((c.clone(), query(&c)?))).collect()
}
fn owned_original(j: &ProxyJournal, current: &Snapshot) -> Option<Snapshot> {
    if j.changes.len() != current.len() { return None; }
    current.iter().map(|(name, value)| {
        let c = j.owned(name, value)?;
        Some((name.clone(), c.original.clone()))
    }).collect()
}
fn active_proxy(values: &Snapshot) -> bool {
    values.iter().any(|(_, v)| {
        let flags = v.flags | v.flags_ui;
        (flags & 2 != 0 && !v.server.is_empty()) || (flags & 4 != 0 && !v.pac.is_empty())
    })
}
pub(super) fn fallback_guard() -> Result<FallbackGuard> {
    let _lock = lock()?;
    let expected = snapshot_locked()?;
    let journal = ownership::load::<ProxyJournal>(&journal_path()?)?;
    if let Some(j) = &journal { j.validate(&identity::current()?.sid)?; }
    Ok(FallbackGuard { owned_original: journal.as_ref().and_then(|j| owned_original(j, &expected)), expected })
}
// Only our exact withdrawal may advance a pending OFF's snapshot. If the
// watchdog retired first, require the full original captured before OFF.
pub(super) fn restored_guard(previous: Option<&FallbackGuard>) -> Result<FallbackGuard> {
    let _lock = lock()?;
    let expected = snapshot_locked()?;
    if let Some(j) = ownership::load::<ProxyJournal>(&journal_path()?)? {
        j.validate(&identity::current()?.sid)?;
        let original = owned_original(&j, &expected).ok_or_else(conflict)?;
        if previous.is_some_and(|g| g.expected != expected || g.owned_original.as_ref() != Some(&original)) {
            return Err(conflict());
        }
        return Ok(FallbackGuard { expected: original.clone(), owned_original: Some(original) });
    }
    if let Some(g) = previous {
        if g.owned_original.as_ref() == Some(&expected) {
            return Ok(FallbackGuard { expected, owned_original: g.owned_original.clone() });
        }
        if g.expected != expected || g.owned_original.is_some() { return Err(conflict()); }
    }
    if active_proxy(&expected) { return Err(conflict()); }
    Ok(FallbackGuard { expected, owned_original: None })
}
pub fn enable(port: u16, custom_bypass: Option<&str>) -> Result<()> {
    enable_guarded(port, custom_bypass, None, || true)
}
pub(super) fn enable_guarded(port: u16, custom_bypass: Option<&str>, guard: Option<&FallbackGuard>,
                             allowed: impl Fn() -> bool) -> Result<()> {
    enable_with_policy(port, custom_bypass, guard, false, allowed)
}
pub(super) fn enable_explicit(port: u16, custom_bypass: Option<&str>, guard: &FallbackGuard) -> Result<()> {
    enable_with_policy(port, custom_bypass, Some(guard), true, || true)
}
fn enable_with_policy(port: u16, custom_bypass: Option<&str>, guard: Option<&FallbackGuard>,
                      explicit: bool, allowed: impl Fn() -> bool) -> Result<()> {
    let start=std::time::Instant::now();
    let result=enable_inner(port,custom_bypass,guard,explicit,allowed);
    crate::safe_log::observed_result(crate::log_context::Component::Gui,"proxy.set","proxy_write","unknown",start,&result,None);
    result
}
fn conflict() -> Error {
    Error::new("PROXY_CONFLICT", "External proxy change retained")
}
fn admit(allowed: &impl Fn() -> bool) -> Result<()> {
    if !allowed() { return Err(Error::new("CORE_BUSY", "退出或重启期间不恢复代理")); }
    Ok(())
}
fn enable_inner(port: u16, custom_bypass: Option<&str>, guard: Option<&FallbackGuard>,
                explicit: bool, allowed: impl Fn() -> bool) -> Result<()> {
    if custom_bypass.is_some_and(|b| !crate::preferences::valid_bypass(b)) {
        return Err(Error::new("SETTINGS_INVALID", "Invalid custom proxy bypass"));
    }
    if port == 0 { return Err(Error::new("CORE_NOT_READY", "HTTP entry is not ready")); }
    let _lock = lock()?;
    admit(&allowed)?;
    let mut expected = snapshot_locked()?;
    if guard.is_some_and(|g| g.expected != expected) { return Err(conflict()); }
    let id = identity::current()?;
    if let Some(j) = ownership::load::<ProxyJournal>(&journal_path()?)? {
        j.validate(&id.sid)?;
        if !explicit && owned_original(&j, &expected).is_none() { return Err(conflict()); }
        // Only a fresh user ON may reclaim a completely disabled redirect.
        // Reject mixed profiles, PAC/bypass/server edits, and any change since
        // the command began. Restoration must retain the external OFF flags.
        let reclaim = explicit && expected.len() == j.changes.len() && j.changes.iter().all(|c| {
            let mut off = c.installed.clone();
            off.flags = 1;
            off.flags_ui = 1;
            !c.restored && expected.iter().any(|(name, current)| *name == c.connection && *current == off)
        });
        let mut same = !reclaim && !j.changes.is_empty();
        for c in &j.changes {
            if c.restored { same = false; continue; }
            let (_, current) = expected.iter_mut().find(|(name,_)| *name == c.connection)
                .ok_or_else(conflict)?;
            if !reclaim && *current != c.installed { return Err(conflict()); }
            // Only our own journal rollback is allowed to change the baseline.
            *current = c.original.clone();
            if reclaim { current.flags = 1; current.flags_ui = 1; }
            let wanted = c.original.installed_with_bypass(port, custom_bypass);
            same &= c.installed.server == wanted.server && c.installed.bypass == wanted.bypass;
        }
        admit(&allowed)?;
        if same { return Ok(()); }
        restore_locked()?;
    } else if !explicit && active_proxy(&expected)
        && guard.and_then(|g| g.owned_original.as_ref()) != Some(&expected)
    {
        // A stable snapshot alone is not authorization to displace a live
        // manual proxy/PAC. Only verified rollback or fresh user ON qualifies.
        return Err(conflict());
    }
    let current = snapshot_locked()?;
    if current != expected { return Err(conflict()); }
    let changes = current.into_iter().map(|(connection, original)| {
        let installed = original.installed_with_bypass(port, custom_bypass);
        ProxyChange { connection, original, installed, restored: true }
    }).collect();
    commit_locked(ProxyJournal {schema:1, owner_sid:id.sid, session:id.session, changes}, allowed)
}

// Persist the entire snapshot, but arm only the next connection. A later
// profile may have foreign fields equal to our predicted write. Never try
// to restore those fields if we did not even call apply for that profile.
fn commit_locked(mut journal: ProxyJournal, allowed: impl Fn() -> bool) -> Result<()> {
    journal.validate(&identity::current()?.sid)?;
    let path = journal_path()?;
    for c in &mut journal.changes { c.restored = true; }
    let mut attempted = 0;
    let result: Result<()> = (|| {
        for i in 0..journal.changes.len() {
            admit(&allowed)?;
            journal.changes[i].restored = false;
            ownership::save(&path, &journal)?;
            let c = &journal.changes[i];
            // Recheck after the durable write. WinINet has no atomic CAS.
            if query(&c.connection)? != c.original { return Err(conflict()); }
            admit(&allowed)?;
            attempted = i + 1; // apply itself can fail after a partial change
            apply(&c.connection, &c.installed)?;
            let start = std::time::Instant::now();
            let readback = query(&c.connection);
            crate::safe_log::observed_result(crate::log_context::Component::Gui, "proxy.set",
                "proxy_readback", "unknown", start, &readback, None);
            if readback? != c.installed {
                return Err(Error::new("PROXY_READBACK", "Proxy write was not fully acknowledged"));
            }
        }
        Ok(())
    })();
    if let Err(primary) = &result {
        let id = crate::safe_log::component("network.recovery", crate::log_context::Component::Gui,
            "proxy.set", crate::log_context::Phase::Commit, Some(&primary.code), None);
        if journal.changes.get(attempted).is_some_and(|c| !c.restored) {
            journal.changes[attempted].restored = true;
            // Disarm a rejected pre-write even if a later rollback needs retry.
            let _ = ownership::save(&path, &journal);
        }
        if attempted > 0 || path.exists() {
            if let Err(e) = restore_journal_locked(path, journal) {
                crate::safe_log::component("network.cleanup_failed", crate::log_context::Component::Gui,
                    "proxy.set", crate::log_context::Phase::Restore, Some(&e.code), Some(id));
            }
        }
    }
    result
}
pub fn restore()->Result<()>{let start=std::time::Instant::now();let result=(||{let _lock=lock()?;restore_locked()})();crate::safe_log::observed_result(crate::log_context::Component::Gui,"proxy.set","proxy_restore","unknown",start,&result,None);result}
fn restore_locked()->Result<()>{
 let path=journal_path()?;let Some(j)=ownership::load::<ProxyJournal>(&path)? else{return Ok(());};let id=identity::current()?;j.validate(&id.sid)?;
 restore_journal_locked(path, j)
}
fn restore_journal_locked(path:PathBuf,mut j:ProxyJournal)->Result<()>{
    let mut failure = None;
    for i in (0..j.changes.len()).rev() {
        if j.changes[i].restored { continue; }
        // A missing/unreadable RAS profile cannot keep the default connection
        // pointed at an exiting core. Only checkpoint verified withdrawals.
        if let Err(e) = restore_change(&j.changes[i]) {
            failure.get_or_insert(e);
            continue;
        }
        j.changes[i].restored = true;
        // The checkpoint only saves work: restoring a connection twice is
        // harmless, leaving the next one redirected is not. The journal goes
        // away below once every connection is back.
        let _ = ownership::save(&path, &j);
    }
    if let Some(e) = failure { return Err(e); }
    std::fs::remove_file(path).map_err(|e| Error::io("JOURNAL_REMOVE", &e))
}
fn restore_change(c: &ProxyChange) -> Result<()> {
  let current=query(&c.connection)?;
  // Field-wise ownership checks also recover a partial WinINet option commit.
  // Foreign fields are copied forward unchanged; a full-tuple match is not
  // required to restore another field that is still exactly our write.
  let mut desired=current.clone();let mut conflict=false;
  macro_rules! restore_field{($f:ident)=>{if current.$f==c.installed.$f{desired.$f=c.original.$f.clone();}else if current.$f!=c.original.$f{conflict=true;}};}
  // A third server owns the enable bits too. Clearing them would silently
  // disable its redirect. Keep field-wise rollback for a partial apply where
  // the server is still the original, and restore our own bypass as before.
  if current.server.is_empty() || current.server==c.original.server || current.server==c.installed.server {
   restore_field!(flags);restore_field!(flags_ui);
  }
  restore_field!(server);restore_field!(bypass);restore_field!(pac);restore_field!(autodiscovery_flags);
  if desired!=current{apply(&c.connection,&desired)?;if query(&c.connection)?!=desired{return Err(Error::new("PROXY_READBACK","Proxy restore has not settled; journal retained"));}}
  if conflict{crate::safe_log::component("network.recovery",crate::log_context::Component::Gui,"proxy.set",crate::log_context::Phase::Restore,Some("PROXY_CONFLICT"),None);}
  Ok(())
}
// The switch must offer OFF while any journalled connection still redirects
// to Kat. Confirmation of ON is stricter: all journalled settings must match.
#[derive(Default)]
pub(super) struct ProxyObservation {
    pub(super) enabled: bool,
    pub(super) error: Option<String>,
}

pub(super) fn observe() -> Result<ProxyObservation> {
    let _lock = lock()?;
    observe_locked()
}
// Sampling for the tray must not delay TUN monitoring behind another
// process's recovery mutex. A busy or unreadable sample is not evidence of OFF.
pub(super) fn poll_enabled() -> Result<bool> {
    let _lock = lock_with_timeout(0)?;
    Ok(observe_locked()?.enabled)
}
fn observe_locked() -> Result<ProxyObservation> {
    const PROXY_TYPE_PROXY: u32 = 2;
    let Some(j) = ownership::load::<ProxyJournal>(&journal_path()?)? else {
        return Ok(ProxyObservation::default());
    };
    j.validate(&identity::current()?.sid)?;
    let mut enabled = false;
    let mut exact = true;
    let mut unreadable = None;
    for c in &j.changes {
        if c.restored { exact = false; continue; }
        match query(&c.connection) {
            Ok(current) => {
                enabled |= current.flags & PROXY_TYPE_PROXY != 0
                    && !current.server.is_empty() && current.server == c.installed.server;
                exact &= current == c.installed;
            }
            Err(e) => unreadable = Some(e),
        }
    }
    // One unreadable profile neither proves OFF nor invalidates evidence of
    // routing on another connection. Never confirm an incomplete read as ON.
    let error = match unreadable {
        Some(e) if !enabled => return Err(e),
        Some(e) => Some(e.code),
        None if enabled && !exact => Some(conflict().code),
        None => None,
    };
    Ok(ProxyObservation { enabled, error })
}

pub fn enabled() -> Result<bool> { Ok(observe()?.enabled) }

// In-memory only: exact pre-handover proxy intent, never logged or persisted as
// a new schema. UAC cancellation uses this read-only snapshot without mutation.
pub fn handover_intent()->Result<Option<ProxyJournal>>{
 let _lock=lock()?;let Some(j)=ownership::load::<ProxyJournal>(&journal_path()?)? else{return Ok(None)};j.validate(&identity::current()?.sid)?;
 for c in &j.changes{if c.restored||query(&c.connection)?!=c.installed{return Err(Error::new("PROXY_CONFLICT","External proxy change retained"));}}
 Ok((!j.changes.is_empty()).then_some(j))
}
/// Caller must first confirm the previous monitor exited, the recovered HTTP
/// endpoint is ready, and a NEW monitor is already watching that exact core.
pub fn resume_handover(intent:&ProxyJournal,allowed:impl Fn()->bool)->Result<()>{
 let _lock=lock()?;let path=journal_path()?;intent.validate(&identity::current()?.sid)?;
 if path.exists(){return Err(Error::new("PROXY_RECOVERY","Previous proxy recovery remains pending"));}
 let mut current=Vec::new();for c in connections()?{current.push((c.clone(),query(&c)?));}
 if !intent.handover_restored(&current){return Err(Error::new("PROXY_CONFLICT","External proxy change retained; previous intent not overwritten"));}
 commit_locked(intent.clone(), allowed)
}
