//! Production proxy transaction and on-disk journal, in-memory OS boundary.
#![allow(dead_code)]
use crate::{Error, Result, ownership::{self, ProxyChange, ProxyJournal, ProxyValue}};
use std::{cell::{Cell, RefCell}, path::PathBuf};
mod identity {
    pub use crate::identity::workspace;
    pub struct Id { pub sid: String, pub session: u32 }
    pub fn current() -> crate::Result<Id> { Ok(Id { sid: "owner".into(), session: 1 }) }
}
fn lock() -> Result<()> { Ok(()) }
fn lock_with_timeout(timeout: u32) -> Result<()> {
    assert_eq!(timeout, 0);
    if RACE.get() == "locked" { return Err(Error::new("PROXY_BUSY", "busy monitor sample")); }
    Ok(())
}
fn original() -> ProxyValue {
    ProxyValue { flags:1, flags_ui:1, server:String::new(), bypass:String::new(), pac:String::new(), autodiscovery_flags:0 }
}
fn foreign() -> ProxyValue {
    // Some fields intentionally match Kat's prediction. A journal that claims
    // untouched entries would wrongly roll them back, despite the foreign server.
    ProxyValue { server:"external:80".into(), ..original().installed(8080) }
}
thread_local! {
    pub(super) static STATE: RefCell<[ProxyValue;2]> = RefCell::new([original(),original()]);
    static ENUMS: Cell<u32> = const { Cell::new(0) };
    pub(super) static RACE: Cell<&'static str> = const { Cell::new("") };
    static WRITES: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}
fn connections() -> Result<Vec<Option<String>>> {
    ENUMS.set(ENUMS.get()+1);
    if RACE.get()=="resnapshot" && ENUMS.get()==3 {
        STATE.with_borrow_mut(|s| s[1]=foreign());
    }
    if RACE.get()=="single" { return Ok(vec![None]); }
    let name = match RACE.get() {
        "long_ras" => "界".repeat(254) + "🌐",
        "oversize_ras" => "界".repeat(255) + "🌐",
        _ => "vpn".into(),
    };
    Ok(vec![None, Some(name)])
}
fn query(c: &Option<String>) -> Result<ProxyValue> {
    if (RACE.get()=="default_unreadable" && c.is_none()) || (RACE.get()=="ras_unreadable" && c.is_some()) {
        return Err(Error::new("PROXY_QUERY", "test read failure"));
    }
    Ok(STATE.with_borrow(|s| s[usize::from(c.is_some())].clone()))
}
fn apply(c: &Option<String>, v: &ProxyValue) -> Result<()> {
    let i=usize::from(c.is_some());
    WRITES.with_borrow_mut(|writes| writes.push(i));
    STATE.with_borrow_mut(|s| {
        s[i]=v.clone();
        if i==0 && *v!=original() && RACE.get()=="between" { s[1]=foreign(); }
    });
    Ok(())
}
include!("../../src/windows/proxy_transaction.rs");

fn check_race(race: &'static str, writes: &[usize]) {
    RACE.set(race);
    let before=fallback_guard().unwrap();
    let result=enable_guarded(8080,None,Some(&before),|| true);
    assert_eq!(result.unwrap_err().code,"PROXY_CONFLICT");
    STATE.with_borrow(|s| assert_eq!(s, &[original(),foreign()]));
    WRITES.with_borrow(|w| assert_eq!(w,writes));
    assert!(!journal_path().unwrap().exists());
}
#[test]
fn review_takeover_at_final_snapshot_is_not_adopted_as_baseline() {
    check_race("resnapshot", &[]);
}
#[test]
fn review_takeover_between_writes_rolls_back_only_written_connections() {
    check_race("between", &[0,0]);
}

#[test]
fn review_lifecycle_veto_between_connection_writes_rolls_back_prefix() {
    let result = enable_guarded(8080, None, None, || WRITES.with_borrow(Vec::is_empty));
    assert_eq!(result.unwrap_err().code, "CORE_BUSY");
    WRITES.with_borrow(|w| assert_eq!(w, &[0,0]));
    STATE.with_borrow(|s| assert_eq!(s, &[original(),original()]));
    assert!(!journal_path().unwrap().exists());
}

#[test]
fn review_replacing_own_journal_accepts_only_its_exact_restoration() {
    enable(8080,None).unwrap();
    let before = fallback_guard().unwrap();
    enable_guarded(8081,Some("custom"),Some(&before),|| true).unwrap();
    let installed = original().installed_with_bypass(8081,Some("custom"));
    STATE.with_borrow(|s| assert_eq!(s, &[installed.clone(),installed]));
    restore().unwrap();
    STATE.with_borrow(|s| assert_eq!(s, &[original(),original()]));
    assert!(!journal_path().unwrap().exists());
}

#[test]
fn valid_utf16_ras_name_roundtrips_journal() {
    RACE.set("long_ras");
    enable(8080, None).unwrap();
    assert!(enabled().unwrap());
    restore().unwrap();
    STATE.with_borrow(|s| assert_eq!(s, &[original(),original()]));
    assert!(!journal_path().unwrap().exists());
}

#[test]
fn invalid_ras_name_is_rejected_before_first_write() {
    RACE.set("oversize_ras");
    assert_eq!(enable(8080, None).unwrap_err().code, "JOURNAL_INVALID");
    WRITES.with_borrow(|w| assert!(w.is_empty()));
    assert!(!journal_path().unwrap().exists());
}

#[test]
fn partial_apply_still_restores_flags_when_server_was_never_changed() {
    RACE.set("single");
    enable(8080, None).unwrap();
    STATE.with_borrow_mut(|s| s[0].server = original().server);
    restore().unwrap();
    STATE.with_borrow(|s| assert_eq!(s[0], original()));
}

#[test]
fn disabled_redirect_with_other_edits_is_not_a_fresh_takeover() {
    RACE.set("single");
    enable(8080, None).unwrap();
    STATE.with_borrow_mut(|s| {
        s[0].flags = 1;
        s[0].flags_ui = 1;
        s[0].pac = "https://external/pac".into();
    });
    let before = fallback_guard().unwrap();
    assert_eq!(enable_explicit(8080, None, &before).unwrap_err().code, "PROXY_CONFLICT");
    assert_eq!(fallback_guard().unwrap(), before);
}

#[test]
fn unreadable_ras_does_not_block_default_restore_or_lose_retry() {
    enable(8080, None).unwrap();
    RACE.set("ras_unreadable");
    assert_eq!(restore().unwrap_err().code, "PROXY_QUERY");
    STATE.with_borrow(|s| assert_eq!(s, &[original(), original().installed(8080)]));
    let journal = ownership::load::<ProxyJournal>(&journal_path().unwrap()).unwrap().unwrap();
    assert!(journal.changes[0].restored && !journal.changes[1].restored);
    STATE.with_borrow_mut(|s| s[0] = foreign());
    RACE.set("");
    restore().unwrap();
    STATE.with_borrow(|s| assert_eq!(s, &[foreign(), original()]));
    WRITES.with_borrow(|w| assert_eq!(w, &[0,1,0,1]));
    assert!(!journal_path().unwrap().exists());
}
