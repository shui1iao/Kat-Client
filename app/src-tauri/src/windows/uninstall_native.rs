//! Native boundary for uninstall. No installer paths, SIDs, process IDs or
//! registry names are taken from user-writable state.
use super::{bad, check_registry, exists, fingerprint, io, FirewallRuleError, Id, Journal, Path, Record, Result, State, LIMIT};
use crate::{error::Error, windows::{
    firewall, identity::{self, wide, wide_os, Handle}, install_location, installed_app,
    installer::Binding, scm::{self, ScHandle}, security, update_handoff, update_install as update,
}};
use std::{os::windows::io::AsRawHandle, ptr::{null, null_mut}};
use windows_sys::Win32::{Foundation::*, Storage::FileSystem::*, System::{Registry::*, Services::*}};
pub(super) use super::super::{JOURNAL, METADATA, STATUS, nonce};
pub(in crate::windows) type Pins = Vec<Handle>;

pub(super) fn pin_state(dir: &Path) -> Result<Pins> {
    if dir != security::journal_dir()? { return Err(bad()); }
    let pins = install_location::pin_runtime_chain(dir, true)?;
    security::verify_protected(dir)?;
    Ok(pins)
}
pub(super) fn pin_target(j: &State, dir: &Path, session: u32) -> Result<Pins> {
    let admin = identity::current()?;
    if j.sid != admin.sid || !j.sid.starts_with("S-1-5-21-") || session == 0 || session != admin.session
        || j.record.is_none() && j.app() != install_location::default_root()?
    { return Err(bad()); }
    let mut pins = install_location::validate_target(j.app())?;
    let runtime = install_location::runtime_root()?;
    if runtime != dir.join("Runtime") || j.record.as_ref().and_then(|r| r.runtime.as_ref())
        .is_some_and(|r| !security::same_path(Path::new(r), &runtime)) { return Err(bad()); }
    if exists(&runtime)? {
        pins.extend(install_location::pin_runtime_chain(&runtime, true)?);
        security::verify_protected(&runtime)?;
    }
    if !j.split() && exists(j.app())? { pins.extend(install_location::pin_chain(j.app(), true)?); }
    // Hold each existing product directory through placement checks and all
    // renames. Never rely on the temporary file-ID lookup to pin its parent.
    for path in j.dirs(dir).into_iter().skip(1) {
        if let Some((handle, _)) = directory(&path, FILE_TRAVERSE)? { pins.push(handle); }
    }
    Ok(pins)
}
fn object_id(h: HANDLE, directory: bool) -> Result<Id> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(h, &mut info) } == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
    { return Err(bad()); }
    Ok((info.dwVolumeSerialNumber.into(), (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow)))
}
fn directory(p: &Path, access: u32) -> Result<Option<(Handle, Id)>> {
    if !exists(p)? { return Ok(None); }
    let h = Handle(unsafe { CreateFileW(wide_os(p.as_os_str()).as_ptr(), access | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, null_mut()) });
    if h.0 == INVALID_HANDLE_VALUE { return Err(io(std::io::Error::last_os_error())); }
    let id = object_id(h.0, true)?;
    security::verify_protected(p)?;
    Ok(Some((h, id)))
}
pub(super) fn directory_id(p: &Path) -> Result<Option<Id>> { Ok(directory(p, 0)?.map(|(_, id)| id)) }
pub(super) fn remove_empty(p: &Path, expected: Id) -> Result<()> {
    // After dropping no-delete pins the app's parent may be mutable. Delete by
    // the checked directory handle, not a second lookup through that parent.
    if !exists(p)? { return Ok(()); }
    let parent = p.parent().ok_or_else(bad)?;
    let _parent = if parent.file_name().is_some() {
        install_location::pin_app_chain(parent, true)?
    } else {
        install_location::pin_app_chain(p, false)?
    };
    let Some((h, id)) = directory(p, DELETE)? else { return Ok(()); };
    if id != expected { return Err(bad()); }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe { SetFileInformationByHandle(h.0, FileDispositionInfo, (&disposition as *const FILE_DISPOSITION_INFO).cast(),
        std::mem::size_of_val(&disposition) as u32) } == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_DIR_NOT_EMPTY as i32) { return Err(io(err)); }
    }
    Ok(())
}
pub(super) fn file_identity(p: &Path, f: &std::fs::File) -> Result<(Id, String)> {
    security::verify_protected(p)?;
    Ok((object_id(f.as_raw_handle(), false)?, fingerprint(&update::security_snapshot(p)?)?))
}
pub(super) fn check_binding(p: &Path, sid: &str) -> Result<()> {
    let b: Binding = update::read_protected(p, 1024 * 1024)?.ok_or_else(bad)?;
    if b.schema != 1 || b.sid != sid { return Err(Error::new("INSTALL_BINDING", "服务归属于其他系统用户")); }
    Ok(())
}
pub(super) fn rename(from: &Path, to: &Path) -> Result<()> {
    if unsafe { MoveFileExW(wide_os(from.as_os_str()).as_ptr(), wide_os(to.as_os_str()).as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(io(std::io::Error::last_os_error()));
    }
    Ok(())
}
pub(super) fn read_doc(p: &Path) -> Result<Journal> { update::read_protected(p, LIMIT)?.ok_or_else(bad) }
pub(super) fn remove_private(p: &Path) -> Result<()> { update::remove_regular(p) }
pub(super) fn write_new(p: &Path, b: &[u8]) -> Result<()> { update::private_write(p, b, false) }
pub(super) fn replace_json(p: &Path, doc: &serde_json::Value) -> Result<()> { update::atomic_json(p, doc, false) }

pub(super) fn handoff(pid: u32, stamp: u64) -> Result<()> {
    update_handoff::helper_request_gui_stop(pid, stamp, "uninstall", None)
}
pub(super) fn quiet(j: &State, dir: &Path, session: u32, skip: u32) -> Result<()> {
    update::ensure_target_processes_stopped(j.app(), dir, &j.sid, session, skip)
}
pub(super) fn network_clear(dir: &Path) -> Result<()> {
    for name in ["core-tun-journal-v2.json", "core-tun-journal-v2.next", "core-tun-journal-v2.json.next"] {
        if exists(&dir.join(name))? { crate::windows::elevated::require_recovered()?; break; }
    }
    for name in ["network-journal.json", "network-journal.next", "network-journal.json.next"] {
        if exists(&dir.join(name))? { return Err(Error::new("RECOVERY_PENDING", "卸载前请先恢复网络状态")); }
    }
    Ok(())
}
pub(super) fn remove_firewall(slot: &mut Option<FirewallRuleError>) {
    if let Err(e) = firewall::remove_core_udp_inbound() { slot.get_or_insert(e); }
}

// A service may still be openable after marking for deletion. A fresh
// NotifyServiceStatusChange registration rejects ERROR_SERVICE_MARKED_FOR_DELETE.
// Close that probe handle (cancel notification) before dropping its buffer.
fn require_not_pending(manager: &ScHandle) -> Result<()> {
    unsafe extern "system" fn ignore(_: *const core::ffi::c_void) {}
    let mut notification = SERVICE_NOTIFY_2W { dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
        pfnNotifyCallback: Some(ignore), ..Default::default() };
    let probe = ScHandle(unsafe { OpenServiceW(manager.0, wide(scm::NAME).as_ptr(), SERVICE_QUERY_STATUS) });
    if probe.0.is_null() { return Err(bad()); }
    let rc = unsafe { NotifyServiceStatusChangeW(probe.0, SERVICE_NOTIFY_DELETE_PENDING, &raw mut notification) };
    drop(probe);
    if rc != ERROR_SUCCESS { return Err(bad().native(rc)); }
    Ok(())
}
pub(super) fn open_service(j: &State, dir: &Path) -> Result<Option<ScHandle>> {
    let manager = scm::manager(SC_MANAGER_CONNECT)?;
    let name = wide(scm::NAME);
    let service = ScHandle(unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_ALL_ACCESS) });
    if service.0.is_null() {
        let error = unsafe { GetLastError() };
        if error == ERROR_SERVICE_DOES_NOT_EXIST { return Ok(None); }
        return Err(Error::new("SCM_ACCESS", "无法确认已安装服务状态").native(error));
    }
    let runtime = dir.join("Runtime");
    scm::verify_configuration(&service, if j.split() { &runtime } else { j.app() })?;
    scm::verify_protection(&service)?;
    require_not_pending(&manager)?;
    is_running(&service)?;
    Ok(Some(service))
}
pub(super) fn is_running(s: &ScHandle) -> Result<bool> {
    match scm::state(s)?.dwCurrentState {
        SERVICE_RUNNING => Ok(true), SERVICE_STOPPED => Ok(false), _ => Err(bad()),
    }
}
pub(super) fn stop(s: &ScHandle) -> Result<()> { update::stop_release(s) }
pub(super) fn start(s: &ScHandle) -> Result<()> { scm::start(s) }
pub(super) fn delete_service(s: &ScHandle) -> Result<()> {
    if unsafe { DeleteService(s.0) } == 0 {
        let error = unsafe { GetLastError() };
        return Err(Error::new("SCM_DELETE", "无法删除已安装服务").native(error));
    }
    Ok(())
}

const APPS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kat Client";
struct Key(HKEY);
impl Drop for Key { fn drop(&mut self) { unsafe { RegCloseKey(self.0); } } }
fn key(path: &str) -> Result<Key> {
    let mut h = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), REG_OPTION_OPEN_LINK,
        KEY_READ | KEY_WOW64_64KEY, &mut h) } != ERROR_SUCCESS { return Err(bad()); }
    Ok(Key(h))
}
// Existing readers validate exact protected values/owner/DACL. Refuse even a
// protected key if deleting it could discard extra values or children.
fn exact_leaf(path: &str, count: usize) -> Result<()> {
    let k = key(path)?;
    let (mut children, mut values) = (0, 0);
    unsafe {
        if RegQueryValueExW(k.0, wide("SymbolicLinkValue").as_ptr(), null(), null_mut(), null_mut(), null_mut()) != ERROR_FILE_NOT_FOUND
            || RegQueryInfoKeyW(k.0, null_mut(), null_mut(), null(), &mut children, null_mut(), null_mut(),
                &mut values, null_mut(), null_mut(), null_mut(), null_mut()) != ERROR_SUCCESS
            || children != 0 || values as usize != count { return Err(bad()); }
    }
    Ok(())
}
pub(super) fn apps(root: &Path) -> Result<Option<String>> {
    installed_app::snapshot(root)?.0.map(|rows| { exact_leaf(APPS, rows.len())?; fingerprint(&rows) }).transpose()
}
pub(super) fn registration() -> Result<Option<Record>> {
    let record = install_location::read()?;
    if record.is_some() { exact_leaf(install_location::AUTHORITY_KEY, 1)?; }
    Ok(record)
}
// Same KTM dependency as first registration; no nontransactional fallback.
// Until CommitTransaction, process death aborts BOTH removals and retains the
// exact preimages including their security. No JSON values written back to HKLM.
pub(super) struct Staged(Handle);
impl Drop for Staged {
    fn drop(&mut self) { if !self.0.0.is_null() { unsafe { RollbackTransaction(self.0.0); } } }
}
pub(super) fn stage_registry(j: &State) -> Result<Staged> {
    check_registry(j, false)?;
    if j.record.is_some() { install_location::preflight()?; }
    let handle = Handle(unsafe { CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 0, null()) });
    if handle.0.is_null() || handle.0 == INVALID_HANDLE_VALUE { return Err(bad()); }
    let staged = Staged(handle);
    for (path, present) in [(APPS, j.apps.is_some()), (install_location::AUTHORITY_KEY, j.record.is_some())] {
        if present && unsafe { RegDeleteKeyTransactedW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), KEY_WOW64_64KEY,
            0, staged.0.0, null()) } != ERROR_SUCCESS { return Err(bad()); }
    }
    Ok(staged)
}
pub(super) fn commit_registry(mut staged: Staged) -> Result<()> {
    if unsafe { CommitTransaction(staged.0.0) } == 0 { return Err(bad()); }
    staged.0 = Handle(null_mut());
    Ok(())
}
pub(super) fn flush_registry() -> Result<()> {
    let software = key("SOFTWARE")?;
    if unsafe { RegFlushKey(software.0) } != ERROR_SUCCESS { return Err(bad()); }
    Ok(())
}
