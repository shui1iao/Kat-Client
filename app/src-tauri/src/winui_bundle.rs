//! Ordinary-user launch only. The embedded build has no external UI fallback.
//! The existing signed desktop role covers the index and all compressed bytes.
use crate::error::{Error, Result};
use std::path::PathBuf;

fn bad() -> Error {
    Error::new("WINUI_BUNDLE", "WinUI 文件缺失、损坏或所在目录不安全")
}

pub fn executable() -> Result<PathBuf> {
    #[cfg(windows)]
    { native::launch_path() }
    #[cfg(not(windows))]
    { Err(bad()) }
}

/// The cache is not an installation authority. Before starting the embedded
/// session (including replay of user intent), check the registered desktop
/// role, its protected image/hash and the binding to this non-elevated user.
#[cfg(all(windows, feature = "winui-embedded"))]
pub fn verify_host() -> Result<()> {
    use crate::windows::{identity, install_location, security};
    identity::require_normal_user()?;
    let me = identity::current()?;
    let record = install_location::read()?.ok_or_else(bad)?;
    let exe = std::env::current_exe().map_err(|e| Error::io("HOST_PATH", &e))?;
    if me.session == 0 || record.schema != 2 || record.sid != me.sid
        || !security::same_path(&exe, &PathBuf::from(&record.root).join("kat-desktop.exe"))
    {
        return Err(Error::new("INSTALL_BINDING", "请以安装时的普通用户从已安装目录启动 Kat"));
    }
    security::require_installed()?;
    Ok(())
}

/// Call with `command.env_clear().envs(winui_bundle::environment()?)`.
/// Do not pass PATH, CLR profiler/startup hooks, arbitrary plugin search paths
/// or unrelated host secrets through to the self-contained application.
#[cfg(windows)]
pub fn environment() -> Result<Vec<(&'static str, std::ffi::OsString)>> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
    fn directory(get: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Result<OsString> {
        let mut buf = [0u16; 32768];
        let n = unsafe { get(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() { return Err(bad()); }
        Ok(OsString::from_wide(&buf[..n]))
    }
    let windows = directory(GetWindowsDirectoryW)?;
    let mut vars = vec![("SystemRoot", windows.clone()), ("windir", windows), ("PATH", directory(GetSystemDirectoryW)?)];
    for key in ["TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles",
                "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "SystemDrive",
                "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS", "SESSIONNAME"] {
        if let Some(v) = std::env::var_os(key) { vars.push((key, v)); }
    }
    Ok(vars)
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::{crypto_io, windows::{identity::{self, Handle}, install_location}};
    use std::{fs::File, os::windows::io::AsRawHandle, path::Path, ptr::null_mut, sync::OnceLock};
    use windows_sys::Win32::{Foundation::*, Security::{*, Authorization::*}, Storage::FileSystem::*};

    const APP: &str = "Kat.Native.exe";
    const CODE: &str = "WINUI_BUNDLE";
    const MAX_FILE: u64 = 64 * 1024 * 1024;
    const SEALED: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | DELETE;

    fn io(e: std::io::Error) -> Error { Error::io(CODE, &e) }

    struct Local(*mut std::ffi::c_void);
    impl Drop for Local {
        fn drop(&mut self) { unsafe { LocalFree(self.0); } }
    }
    unsafe fn sid(p: PSID) -> Result<String> {
        let mut text = null_mut();
        if p.is_null() || ConvertSidToStringSidW(p, &mut text) == 0 { return Err(bad()); }
        let _text = Local(text.cast());
        Ok(identity::string(text))
    }

    // A private cache always has a protected, user-only DACL. Its published
    // directories permit no file/subdirectory creation, even by the UI itself.
    // Dev trees may inherit ACLs but cannot have a different ordinary writer.
    #[derive(Clone, Copy, PartialEq)]
    #[allow(dead_code)]
    enum Policy { Ancestor, ProfileRoot, Dev, Private, Stage, PrivateFile, Sealed }

    fn check_acl(h: HANDLE, user: &str, policy: Policy) -> Result<()> {
        unsafe {
            let (mut owner, mut acl, mut sd) = (null_mut(), null_mut(), null_mut());
            let rc = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner, null_mut(), &mut acl, null_mut(), &mut sd);
            let _sd = Local(sd);
            if rc != 0 || sd.is_null() || acl.is_null() { return Err(bad()); }
            let owner = sid(owner)?;
            let trusted = crate::install_location::trusted_owner;
            if owner != user && !(matches!(policy, Policy::Ancestor | Policy::ProfileRoot) && trusted(&owner)) { return Err(bad()); }
            let protected = matches!(policy, Policy::Private | Policy::Stage | Policy::PrivateFile | Policy::Sealed);
            if protected {
                let (mut control, mut rev) = (0, 0);
                if GetSecurityDescriptorControl(sd, &mut control, &mut rev) == 0
                    || control & SE_DACL_PROTECTED == 0 || (*acl).AceCount != 1 { return Err(bad()); }
            }
            for i in 0..(*acl).AceCount {
                let mut ace = null_mut();
                if GetAce(acl, i.into(), &mut ace) == 0 { return Err(bad()); }
                let header = &*ace.cast::<ACE_HEADER>();
                if !protected && (header.AceType == 1 || header.AceFlags & INHERIT_ONLY_ACE as u8 != 0) { continue; }
                if header.AceType != 0 { return Err(bad()); }
                let entry = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                let who = sid((&entry.SidStart as *const u32).cast_mut().cast())?;
                if protected {
                    let (mask, flags) = match policy {
                        Policy::Sealed => (SEALED, 0),
                        Policy::Private | Policy::Stage => (FILE_ALL_ACCESS, 3),
                        Policy::PrivateFile => (FILE_ALL_ACCESS, 0),
                        _ => return Err(bad()),
                    };
                    if who != user || entry.Mask != mask || header.AceFlags != flags { return Err(bad()); }
                } else if who != user && !trusted(&who) {
                    let replace = GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE | FILE_DELETE_CHILD;
                    let mutate = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
                    if entry.Mask & replace != 0 || (policy != Policy::Ancestor && entry.Mask & mutate != 0) {
                        return Err(bad());
                    }
                }
            }
            Ok(())
        }
    }

    fn component(part: &str) -> bool {
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit());
        !reserved && !part.is_empty() && part.len() <= 96 && !part.ends_with('.')
            && part.bytes().enumerate().all(|(i,b)| b.is_ascii_alphanumeric() || b == b'_'
                || (i > 0 && matches!(b, b'.' | b'-')))
    }

    // Keep all immutable handles through CreateProcess and delay-loaded DLLs.
    // pin_app_chain checks fixed local disk, canonical final paths and each
    // non-reparse ancestor without FILE_SHARE_DELETE. Files deny write/delete.
    struct Pins { dirs: Vec<Handle>, files: Vec<File> }
    static LIVE: OnceLock<(PathBuf, Pins)> = OnceLock::new();
    impl Pins {
        fn new(root: &Path, user: &str, policy: Policy) -> Result<Self> {
            let dirs = install_location::pin_app_chain(root, true)?;
            for (i, h) in dirs.iter().enumerate() {
                check_acl(h.0, user, if i + 1 == dirs.len() { policy } else { Policy::Ancestor })?;
            }
            Ok(Self { dirs, files: Vec::new() })
        }
        // Only for a validated single component under an already pinned parent.
        // Do not impose the installer root's 240 *UTF-8 byte* policy on deep
        // localized resources. Retain the same non-reparse, no-delete-share and
        // final-name checks. New staging handles can seal their own DACL; reuse
        // never requests write access to any published object.
        fn dir(&mut self, path: &Path, user: &str, policy: Policy) -> Result<()> {
            use crate::windows::security;
            let name = identity::wide_os(path.as_os_str());
            if name.len() > 260 || !path.file_name().and_then(|n| n.to_str()).is_some_and(component) {
                return Err(bad());
            }
            let access = if policy == Policy::Stage { FILE_GENERIC_READ | WRITE_DAC }
                else { READ_CONTROL | FILE_READ_ATTRIBUTES };
            let h = Handle(unsafe { CreateFileW(name.as_ptr(), access,
                FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, null_mut()) });
            if h.0 == INVALID_HANDLE_VALUE { return Err(io(std::io::Error::last_os_error())); }
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0
                || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                    != FILE_ATTRIBUTE_DIRECTORY { return Err(bad()); }
            let mut buf = [0u16; 512];
            let len = unsafe { GetFinalPathNameByHandleW(h.0, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
            if len == 0 || len >= buf.len() || !security::same_path(
                Path::new(&String::from_utf16(&buf[..len]).map_err(|_| bad())?), path,
            ) { return Err(bad()); }
            check_acl(h.0, user, policy)?;
            self.dirs.push(h);
            Ok(())
        }
    }

    pub(super) fn launch_path() -> Result<PathBuf> {
        identity::require_normal_user()?;
        let who = identity::current()?;
        if who.session == 0 || crate::install_location::trusted_owner(&who.sid) { return Err(bad()); }
        #[cfg(feature = "winui-embedded")]
        let (dir, pins) = embedded::prepare(&who.sid)?;
        #[cfg(not(feature = "winui-embedded"))]
        let (dir, pins) = dev(&who.sid)?;
        let exe = dir.join(APP);
        if LIVE.get_or_init(|| (exe.clone(), pins)).0 != exe { return Err(bad()); }
        Ok(exe)
    }

    #[cfg(not(feature = "winui-embedded"))]
    fn dev(user: &str) -> Result<(PathBuf, Pins)> {
        use crate::windows::security;
        let host = std::env::current_exe().map_err(io)?;
        let root = host.parent().ok_or_else(bad)?;
        let mut pins = Pins::new(root, user, Policy::Dev)?;
        if security::same_path(root, &install_location::default_root()?)
            || install_location::read()?.is_some_and(|v| security::same_path(root, Path::new(&v.root)))
            || ["BUILD-IDENTITY.json", "kat-package-auth.json", "Kat-Uninstall.exe"].iter()
                .any(|n| root.join(n).try_exists().unwrap_or(true)) { return Err(bad()); }
        let dir = root.join("UI");
        fn visit(dir: &Path, pins: &mut Pins, user: &str, depth: usize) -> Result<bool> {
            if depth > 8 { return Err(bad()); }
            pins.dir(dir, user, Policy::Dev)?;
            let mut found = false;
            for item in std::fs::read_dir(dir).map_err(io)? {
                let item = item.map_err(io)?;
                let name = item.file_name().into_string().map_err(|_| bad())?;
                if !component(&name) || pins.dirs.len() + pins.files.len() >= 8192 { return Err(bad()); }
                if item.file_type().map_err(io)?.is_dir() {
                    visit(&item.path(), pins, user, depth + 1)?;
                } else {
                    let (file, n) = crypto_io::open_regular_readonly(&item.path(), true, CODE, CODE)?;
                    if n == 0 || n > MAX_FILE { return Err(bad()); }
                    check_acl(file.as_raw_handle(), user, Policy::Dev)?;
                    pins.files.push(file);
                    found |= name == APP;
                }
            }
            Ok(found)
        }
        if !visit(&dir, &mut pins, user, 0)? { return Err(bad()); }
        Ok((dir, pins))
    }

    #[cfg(feature = "winui-embedded")]
    mod embedded {
        use super::*;
        use flate2::bufread::ZlibDecoder;
        use sha2::{Digest, Sha256};
        use std::{collections::{BTreeMap, BTreeSet}, os::windows::{fs::MetadataExt, io::FromRawHandle}};

        static DATA: &[u8] = include_bytes!(env!("KAT_WINUI_BUNDLE"));
        const MAGIC: &[u8; 16] = b"KAT-WINUI-X64\0\x01\0";

        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Entry { path: String, size: u64, sha256: String, packed: usize }
        struct Bundle {
            key: String,
            dirs: BTreeSet<String>,
            files: BTreeMap<String, (Entry, &'static [u8])>,
        }
        fn parse(data: &'static [u8]) -> Result<Bundle> {
            if !data.starts_with(MAGIC) || !(21..128 * 1024 * 1024).contains(&data.len()) { return Err(bad()); }
            let n = u32::from_le_bytes(data[16..20].try_into().map_err(|_| bad())?) as usize;
            if n > 1024 * 1024 || n > data.len() - 20 { return Err(bad()); }
            let (index, mut bytes) = data[20..].split_at(n);
            let entries: Vec<Entry> = serde_json::from_slice(index).map_err(|_| bad())?;
            if entries.is_empty() || entries.len() > 4096 { return Err(bad()); }
            let mut b = Bundle { key: hex::encode(Sha256::digest(index)), dirs: BTreeSet::new(), files: BTreeMap::new() };
            let mut names = BTreeSet::new();
            let mut total = 0;
            for e in entries {
                if e.path.len() > 128 || e.path.split('/').count() > 8 || !e.path.split('/').all(component)
                    || e.size == 0 || e.size > MAX_FILE || e.sha256.len() != 64
                    || !e.sha256.bytes().all(|c| c.is_ascii_hexdigit()) || e.packed == 0 || e.packed > bytes.len() {
                    return Err(bad());
                }
                total += e.size;
                if total > 384 * 1024 * 1024 { return Err(bad()); }
                for (at, _) in e.path.match_indices('/') {
                    let d = &e.path[..at];
                    if b.dirs.insert(d.into()) && !names.insert(d.to_ascii_lowercase()) { return Err(bad()); }
                }
                if !names.insert(e.path.to_ascii_lowercase()) { return Err(bad()); }
                let (payload, tail) = bytes.split_at(e.packed);
                bytes = tail;
                b.files.insert(e.path.clone(), (e, payload));
            }
            let required = [APP, "Kat.Native.dll", "Kat.Native.deps.json", "Kat.Native.runtimeconfig.json",
                "resources.pri", "Microsoft.ui.xaml.dll", "Microsoft.WinUI.dll", "coreclr.dll", "hostfxr.dll", "hostpolicy.dll"];
            if !bytes.is_empty() || required.iter().any(|n| !b.files.contains_key(*n)) { return Err(bad()); }
            Ok(b)
        }

        fn descriptor(user: &str, policy: Policy) -> Result<Local> {
            let text = match policy {
                Policy::Private => format!("O:{user}D:P(A;OICI;FA;;;{user})"),
                Policy::PrivateFile => format!("O:{user}D:P(A;;FA;;;{user})"),
                Policy::Sealed => format!("D:P(A;;0x{SEALED:08x};;;{user})"),
                _ => return Err(bad()),
            };
            let mut sd = null_mut();
            if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(identity::wide(&text).as_ptr(), 1, &mut sd, null_mut()) } == 0 {
                return Err(bad());
            }
            Ok(Local(sd))
        }
        // try_exists follows symlinks, including a redirected or dangling leaf.
        fn exists(path: &Path) -> Result<bool> {
            match std::fs::symlink_metadata(path) {
                Ok(m) if m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => Ok(true),
                Ok(_) => Err(bad()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(io(e)),
            }
        }
        fn mkdir(path: &Path, sd: &Local) -> Result<()> {
            let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0, bInheritHandle: 0 };
            let name = identity::wide_os(path.as_os_str());
            if unsafe { CreateDirectoryW(name.as_ptr(), &sa) } == 0 { return Err(io(std::io::Error::last_os_error())); }
            Ok(())
        }
        fn seal(handle: HANDLE, sd: &Local, user: &str) -> Result<()> {
            unsafe {
                let (mut present, mut acl, mut defaulted) = (0, null_mut(), 0);
                if GetSecurityDescriptorDacl(sd.0, &mut present, &mut acl, &mut defaulted) == 0
                    || present == 0 || acl.is_null() || SetSecurityInfo(handle, SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        null_mut(), null_mut(), acl, null_mut()) != 0 { return Err(bad()); }
            }
            check_acl(handle, user, Policy::Sealed)
        }

        fn child(dir: &Path, rel: &str) -> PathBuf { dir.join(rel.replace('/', "\\")) }

        // Create only new objects, below already pinned directories. Never fix
        // up, overwrite, execute from or recursively delete an unexpected tree.
        fn expand(cache: &Path, dir: &Path, b: &Bundle, user: &str, sd: &Local) -> Result<()> {
            let sealed = descriptor(user, Policy::Sealed)?;
            let private_file = descriptor(user, Policy::PrivateFile)?;
            let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: private_file.0, bInheritHandle: 0 };
            let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| bad())?;
            let temp = cache.join(format!("stage-{}-{}", std::process::id(), stamp.as_nanos()));
            mkdir(&temp, sd)?;
            // prepare() retains the complete parent chain. Only these newly
            // created children may ever be resealed, via their original handles.
            let mut guards = Pins { dirs: Vec::new(), files: Vec::new() };
            guards.dir(&temp, user, Policy::Stage)?;
            for d in &b.dirs {
                let p = child(&temp, d);
                mkdir(&p, sd)?;
                guards.dir(&p, user, Policy::Stage)?;
            }
            for (name, (entry, data)) in &b.files {
                let path = child(&temp, name);
                let h = unsafe { CreateFileW(identity::wide_os(path.as_os_str()).as_ptr(),
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC, 0, &sa, CREATE_NEW,
                    FILE_FLAG_OPEN_REPARSE_POINT, null_mut()) };
                if h == INVALID_HANDLE_VALUE { return Err(io(std::io::Error::last_os_error())); }
                let mut output = unsafe { File::from_raw_handle(h) };
                check_acl(h, user, Policy::PrivateFile)?;
                let mut z = ZlibDecoder::new(*data);
                crypto_io::copy_verified_stream(&mut z, entry.size, MAX_FILE, &entry.sha256, &mut output,
                    CODE, CODE, "WinUI 内嵌文件校验失败")?;
                if z.total_in() != data.len() as u64 { return Err(bad()); }
                output.sync_all().map_err(io)?;
                seal(output.as_raw_handle(), &sealed, user)?;
            }
            for handle in guards.dirs.iter().rev() {
                seal(handle.0, &sealed, user)?;
            }
            drop(guards);
            // Same volume; no replacement on races. Verify everything at the
            // final path below, not just what was originally written to temp.
            let from = identity::wide_os(temp.as_os_str());
            let to = identity::wide_os(dir.as_os_str());
            if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 { return Err(io(std::io::Error::last_os_error())); }
            Ok(())
        }

        pub(super) fn prepare(user: &str) -> Result<(PathBuf, Pins)> {
            let b = parse(DATA)?;
            let local = identity::known_folder(windows_sys::core::GUID::from_u128(0xf1b32785_6fba_4fcf_9d55_7b8e7f157091))?;
            // Windows may provision FOLDERID_LocalAppData under SYSTEM or
            // Administrators ownership. It is a parent, never an executable root.
            // Still reject every foreign write/replace ACE here. Kat.WinUI and
            // all descendants must be owned exclusively by this user.
            let mut pins = Pins::new(&local, user, Policy::ProfileRoot)?;
            let cache = local.join("Kat.WinUI");
            let dir = cache.join(&b.key);
            // Preflight the longest (published) names, in UTF-16 including NUL,
            // before creating anything. The stage prefix is shorter than the key.
            for name in b.files.keys() {
                let p = child(&dir, name);
                if identity::wide_os(p.as_os_str()).len() > 260 { return Err(bad()); }
            }
            let sd = descriptor(user, Policy::Private)?;
            if !exists(&cache)? { mkdir(&cache, &sd)?; }
            pins.dir(&cache, user, Policy::Private)?;
            if !exists(&dir)? { expand(&cache, &dir, &b, user, &sd)?; }
            pins.dir(&dir, user, Policy::Sealed)?;
            for d in &b.dirs { pins.dir(&child(&dir, d), user, Policy::Sealed)?; }
            // Count and match all actual entries, including case, hidden files
            // and directories. No on-disk manifest or sentinel is trusted.
            let mut count = 0;
            for d in std::iter::once("").chain(b.dirs.iter().map(String::as_str)) {
                for item in std::fs::read_dir(child(&dir, d)).map_err(io)? {
                    let leaf = item.map_err(io)?.file_name().into_string().map_err(|_| bad())?;
                    let rel = if d.is_empty() { leaf } else { format!("{d}/{leaf}") };
                    if !b.files.contains_key(&rel) && !b.dirs.contains(&rel) { return Err(bad()); }
                    count += 1;
                }
            }
            if count != b.files.len() + b.dirs.len() { return Err(bad()); }
            for (name, (entry, _)) in b.files {
                let file = crypto_io::pin_verified_file(&child(&dir, &name), Some(entry.size), MAX_FILE,
                    &entry.sha256, true, CODE, "WinUI 本地文件校验失败")?;
                check_acl(file.as_raw_handle(), user, Policy::Sealed)?;
                pins.files.push(file);
            }
            Ok((dir, pins))
        }
    }
}
