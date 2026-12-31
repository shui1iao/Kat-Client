//! Safe diagnostic history only. User <=12 MiB; service <=4 MiB including
//! the legacy network-last-error.json and .next (each already bounded at 1 MiB).
//! Fixed 128 KiB segments, no temp/backup files, bounded nonblocking ingress.
//! Logs are NOT recovery journals: a crash may leave one incomplete final line.
#![cfg_attr(not(windows), allow(dead_code, unused_imports))]
use crate::{error::{Error,Result},safe_log::LogEntry};
use std::{path::PathBuf,fs::{File,OpenOptions},io::{Read,Write},sync::{Arc,Mutex,OnceLock,atomic::{AtomicU64,AtomicU32,Ordering},mpsc::{self,SyncSender}},time::{Duration,SystemTime,UNIX_EPOCH}};
use serde::{Serialize,Deserialize};
const SEGMENT:usize=128*1024;const LINE:usize=4096;
#[derive(Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]struct Stored{schema:u32,unix_ms:u64,entry:LogEntry}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]pub struct Snapshot{pub entries:Vec<LogEntry>,pub dropped:u64,pub suppressed:u64,pub omitted:u64,pub write_failures:u64,pub retention_days:u32,pub loading:bool}
struct Archive{tx:SyncSender<Command>,days:AtomicU32,dropped:AtomicU64,failed:AtomicU64,suppressed:AtomicU64,gate:Mutex<std::collections::HashMap<String,(std::time::Instant,u64)>>,cache:Mutex<(Tail,bool)>}
enum Command{Entry(LogEntry),Trim,Flush(mpsc::Sender<()>)}

// The worker builds this off-lock. Publish the count and entries together;
// snapshots share only immutable records with the next worker batch.
#[derive(Default, Clone)]
struct Tail {
    rows: Vec<(usize, Arc<Stored>)>,
    omitted: u64,
}

impl Tail {
    fn merge(&mut self, slot: usize, values: Vec<Stored>) {
        if values.is_empty() { return; }
        self.rows.extend(values.into_iter().map(|v| (slot, Arc::new(v))));
        // Full reads visit slots in numeric order, then lines in file order.
        // Include the slot for ties across wraparound; stable sort preserves
        // line order within a slot, even when keys are completely identical.
        self.rows.sort_by_key(|(i, v)| (v.unix_ms, v.entry.meta.as_ref().map_or(0, |m| m.instance), v.entry.seq, *i));
        let skip = self.rows.len().saturating_sub(512);
        self.rows.drain(..skip);
        self.omitted += skip as u64;
    }
}
static ARCHIVE:OnceLock<Arc<Archive>>=OnceLock::new();
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis().min(u64::MAX as u128)as u64}
pub fn enqueue(e:&LogEntry){if let Some(a)=ARCHIVE.get(){let mut e=e.clone();e.group=None;if !crate::safe_log::valid_persistent(&e){a.dropped.fetch_add(1,Ordering::Relaxed);return;}if e.tun.is_none()&&e.event!="network.cleanup_failed"&&!e.meta.as_ref().is_some_and(|m|matches!(m.phase,crate::log_context::Phase::Restore)&&matches!(m.outcome,crate::log_context::Outcome::Failure)){let m=e.meta.as_ref().unwrap();let key=format!("{:?}:{}:{}:{:?}:{}:{}:{:?}:{:?}:{:?}:{:?}:{:?}",m.component,m.instance,format!("{}:{}",e.event,m.operation),e.code,m.generation,m.revision,m.phase,e.reason,e.rule,e.cause,e.runtime.as_ref().map(|r|(&r.stage,&r.category,&r.protocol,&r.direction,&r.action,&r.trigger,r.elevation.as_ref().and_then(|e|e.service.as_ref().map(|s|&s.last).or(e.gui.as_ref())).map(|o|(&o.stage,&o.outcome,&o.code)))));let key=if let Some(detail)=&e.detail{format!("{key}:{detail:?}:{:?}",e.win32)}else{key};let mut gate=a.gate.lock().unwrap();if !gate.contains_key(&key)&&gate.len()>=64{if let Some(k)=gate.keys().next().cloned(){gate.remove(&k);}}let bucket=gate.entry(key).or_insert((std::time::Instant::now()-Duration::from_secs(11),0));if bucket.0.elapsed()<Duration::from_secs(10){bucket.1+=1;a.suppressed.fetch_add(1,Ordering::Relaxed);return;}if let Some(m)=e.meta.as_mut(){m.suppressed=m.suppressed.saturating_add(bucket.1);}*bucket=(std::time::Instant::now(),0);}
 if a.tx.try_send(Command::Entry(e)).is_err(){a.dropped.fetch_add(1,Ordering::Relaxed);}}}
pub(crate) fn retention_days() -> u32 {
    ARCHIVE.get().map_or(7, |a| a.days.load(Ordering::Acquire))
}

pub(crate) fn contains_tun(instance: u64, seq: u64) -> bool {
    ARCHIVE.get().is_some_and(|a| {
        a.cache.lock().unwrap().0.rows.iter().any(|(_, v)| {
            v.entry.tun.as_ref().is_some_and(|t| t.source_instance == instance && t.source_seq == seq)
        })
    })
}

pub fn snapshot() -> Snapshot {
    snapshot_tail(usize::MAX)
}

pub(crate) fn snapshot_tail(limit: usize) -> Snapshot {
    if let Some(a) = ARCHIVE.get() {
        let cache = a.cache.lock().unwrap();
        let skip = cache.0.rows.len().saturating_sub(limit);
        Snapshot {
            entries: cache.0.rows[skip..].iter().map(|(_, v)| v.entry.clone()).collect(),
            loading: cache.1,
            dropped: a.dropped.load(Ordering::Relaxed),
            suppressed: a.suppressed.load(Ordering::Relaxed),
            omitted: cache.0.omitted + skip as u64,
            write_failures: a.failed.load(Ordering::Relaxed),
            retention_days: a.days.load(Ordering::Acquire),
        }
    } else {
        Snapshot {
            entries: vec![], loading: false, dropped: 0, suppressed: 0,
            omitted: 0, write_failures: 1, retention_days: 7,
        }
    }
}
pub fn retention(days:u32)->Result<()>{if ![1,7,30].contains(&days){return Err(Error::new("SETTINGS_INVALID","Expected 1, 7 or 30 log retention days"));}crate::crash_private::retention(days);if let Some(a)=ARCHIVE.get(){a.days.store(days,Ordering::Release);a.tx.try_send(Command::Trim).map_err(|_|Error::new("LOG_QUEUE_FULL","Diagnostic trim is pending"))?;}Ok(())}
pub fn flush(){if let Some(a)=ARCHIVE.get(){let(tx,rx)=mpsc::channel();if a.tx.try_send(Command::Flush(tx)).is_ok(){let _=rx.recv_timeout(Duration::from_millis(750));}}}
#[cfg(windows)]pub fn init_user(store:&crate::user_store::Store,days:u32){crate::crash_private::init(store,days);let path=store.path().join("diagnostic-safe");init(path,false,days);}
#[cfg(windows)]pub fn init_service(){let result:Result<(PathBuf,u32)>=(||{let parent=crate::windows::security::journal_dir()?;crate::windows::security::verify_protected(&parent)?;let path=parent.join("DiagnosticSafe");if !path.exists(){std::fs::create_dir(&path).map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?;crate::windows::security::protect(&path,false)?;}crate::windows::security::verify_protected(&path)?;let days=crate::ownership::load::<Retention>(&parent.join("diagnostic-retention.json"))?.map(|r|r.days).unwrap_or(7);if ![1,7,30].contains(&days){return Err(Error::new("SETTINGS_INVALID","Invalid service retention"));}Ok((path,days))})();if let Ok((p,d))=result{init(p,true,d);}}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]struct Retention{days:u32}
#[cfg(windows)]pub fn service_retention(days:u32)->Result<()>{if ![1,7,30].contains(&days){return Err(Error::new("SETTINGS_INVALID","Invalid log retention"));}let parent=crate::windows::security::journal_dir()?;crate::windows::security::verify_protected(&parent)?;let path=parent.join("DiagnosticSafe");crate::windows::security::verify_protected(&path)?;let retention_path=parent.join("diagnostic-retention.json");crate::windows::security::no_reparse(&retention_path)?;crate::ownership::save(&retention_path,&Retention{days})?;#[cfg(not(test))]crate::windows::security::protect(&retention_path,false)?;retention(days)}
#[cfg(windows)]fn init(path:PathBuf,protected:bool,days:u32){if ARCHIVE.get().is_some(){return;}let(tx,rx)=mpsc::sync_channel(128);let a=Arc::new(Archive{tx,days:AtomicU32::new(if [1,7,30].contains(&days){days}else{7}),dropped:AtomicU64::new(0),failed:AtomicU64::new(0),suppressed:AtomicU64::new(0),gate:Mutex::new(std::collections::HashMap::new()),cache:Mutex::new((Tail::default(),true))});if ARCHIVE.set(a.clone()).is_err(){return;}
 let worker=a.clone();if std::thread::Builder::new().name("kat-safe-log".into()).spawn(move||{
  let mut io=Files{path,protected,slots:if protected{15}else{95},current:0};let mut index=None;let mut pending=Vec::new();let mut trim=true;let mut observed_days=worker.days.load(Ordering::Acquire);let mut last=std::time::Instant::now();
  loop{let mut flush=None;let idle_timeout=if pending.is_empty()&&!trim{Duration::from_secs(60)}else{Duration::from_millis(500)};match rx.recv_timeout(idle_timeout){Ok(Command::Entry(e))=>pending.push(e),Ok(Command::Trim)=>trim=true,Ok(Command::Flush(tx))=>flush=Some(tx),Err(mpsc::RecvTimeoutError::Disconnected)=>break,Err(_)=>{}}
   while pending.len()<128{match rx.try_recv(){Ok(Command::Entry(e))=>pending.push(e),Ok(Command::Trim)=>trim=true,Ok(Command::Flush(tx))=>{flush=Some(tx);break},Err(_)=>break}}
   let days=worker.days.load(Ordering::Acquire);if days!=observed_days{trim=true;observed_days=days;}
   if pending.is_empty()&&!trim&&last.elapsed()<Duration::from_secs(60)&&flush.is_none(){continue;}
   let attempted=pending.len();let mut processed=0usize;let result=(||{let _guard=io.guard()?;io.scan()?;
    if trim || index.is_none() || last.elapsed() >= Duration::from_secs(60) {
        index = None;
        io.trim(days, &worker)?;
        if !io.protected { crate::crash_private::retention(days); }
        trim = false;
        last = std::time::Instant::now();
    }
    let next = io.batch(index.take(), &mut pending, &mut processed, &worker)?;
    if days != worker.days.load(Ordering::Acquire) {
        // Do not republish a tail built under the previous retention policy.
        trim = true;
        *worker.cache.lock().unwrap() = (Tail::default(), true);
    } else {
        let tail = next.tail.clone();
        *worker.cache.lock().unwrap() = (tail, false);
        index = Some(next);
    }
    Ok::<(),Error>(())})();
   if result.is_err() {
       worker.failed.fetch_add(1,Ordering::Relaxed);
       worker.dropped.fetch_add(attempted.saturating_sub(processed)as u64,Ordering::Relaxed);
       pending.clear();
       // A failed trim, rotation or sync may already have changed the disk.
       index = None;
       *worker.cache.lock().unwrap() = (Tail::default(), false);
   }
   if let Some(tx)=flush{let _=tx.send(());}
  }
 }).is_err(){a.failed.fetch_add(1,Ordering::Relaxed);}}

// Only the active segment is mutable between rotations. Verify its exact
// bytes, and re-check every sealed file through the same checked handle as
// a full read. Never trust a directory listing or length alone.
#[derive(PartialEq)]
enum Stamp {
    Missing,
    Unknown,
    File { volume: u64, id: u64, len: u64, written: i64, changed: i64 },
}

#[derive(Default)]
struct Index {
    tail: Tail,
    active: Vec<u8>,
    stamps: Vec<Stamp>,
}

#[cfg(any(windows, all(test, target_os = "linux")))]
struct Files{path:PathBuf,protected:bool,slots:usize,current:usize}
#[cfg(any(windows, all(test, target_os = "linux")))]
impl Files{
 #[cfg(windows)]
 fn guard(&self)->Result<Option<crate::user_store::Guard>>{if self.protected{crate::windows::security::verify_protected(&self.path)?;Ok(None)}else{let store=crate::user_store::Store::new(self.path.clone())?;Ok(Some(store.guard()?))}}
 fn name(&self,i:usize)->PathBuf{self.path.join(format!("events-{i:03}.jsonl"))}
 #[cfg(windows)]
 fn open(&self,i:usize,write:bool)->Result<(File, Stamp)>{use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};let mut o=OpenOptions::new();o.read(true).custom_flags(0x00200000).share_mode(if write{0}else{1});if write{o.write(true).create(true);}let f=o.open(self.name(i)).map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?;let m=f.metadata().map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?;use std::os::windows::fs::MetadataExt;let mut info=windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();if !m.is_file()||m.file_attributes()&0x400!=0||unsafe{windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle(f.as_raw_handle(),&mut info)}==0||info.nNumberOfLinks!=1{return Err(Error::new("FILE_LINK","Unsafe diagnostic file"));}if m.len()>SEGMENT as u64{return Err(Error::new("FILE_LIMIT","Diagnostic segment exceeds budget"));}
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx, FileBasicInfo, FILE_BASIC_INFO};
        let mut basic = FILE_BASIC_INFO::default();
        let id = (info.nFileIndexHigh as u64) << 32 | info.nFileIndexLow as u64;
        let stamp = if !write && id != 0 && unsafe {
            GetFileInformationByHandleEx(f.as_raw_handle(), FileBasicInfo,
                (&mut basic as *mut FILE_BASIC_INFO).cast(), std::mem::size_of::<FILE_BASIC_INFO>() as u32)
        } != 0 && basic.ChangeTime != 0 {
            Stamp::File { volume: info.dwVolumeSerialNumber as u64, id, len: m.len(),
                written: basic.LastWriteTime, changed: basic.ChangeTime }
        } else { Stamp::Unknown };
        Ok((f, stamp))
    }

    #[cfg(all(test, target_os = "linux"))]
    fn open(&self, i: usize, write: bool) -> Result<(File, Stamp)> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let f = OpenOptions::new().read(true).write(write).create(write).custom_flags(0x20000)
            .open(self.name(i)).map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?;
        let m = f.metadata().map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?;
        if !m.is_file() || m.nlink() != 1 || m.len() > SEGMENT as u64 {
            return Err(Error::new("FILE_LINK", "Unsafe diagnostic file"));
        }
        Ok((f, Stamp::File { volume: m.dev(), id: m.ino(), len: m.len(),
            written: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
            changed: m.ctime() * 1_000_000_000 + m.ctime_nsec() }))
    }
 fn scan(&self)->Result<()>{let mut total=0u64;for e in std::fs::read_dir(&self.path).map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?{let e=e.map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?;let m=std::fs::symlink_metadata(e.path()).map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?;total=total.saturating_add(m.len());let n=e.file_name();let n=n.to_string_lossy();if !segment_name(&n,self.slots){return Err(Error::new("LOG_DIRECTORY_CONFLICT","Unexpected diagnostic directory content retained"));}}if total>(self.slots as u64+1)*SEGMENT as u64{return Err(Error::new("FILE_LIMIT","Diagnostic partition capacity exceeded"));}Ok(())}
    fn load(&self, i: usize, contents: bool) -> Result<(Vec<u8>, Stamp)> {
        if !self.name(i).try_exists().map_err(|e| Error::io("LOG_WRITE_FAILED", &e))? {
            return Ok((vec![], Stamp::Missing));
        }
        let (mut f, stamp) = self.open(i, false)?;
        let mut b = Vec::new();
        if contents { f.read_to_end(&mut b).map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?; }
        Ok((b, stamp))
    }
 fn decode(&self,b:&[u8],a:&Archive)->Vec<Stored>{let mut out=Vec::new();for line in b.split(|c|*c==b'\n'){if line.is_empty(){continue;}let v=if line.len()<=LINE{serde_json::from_slice::<Stored>(line).ok()}else{None};if let Some(v)=v.filter(|v|v.schema==1&&crate::safe_log::valid_persistent(&v.entry)){out.push(v);}else{a.dropped.fetch_add(1,Ordering::Relaxed);}}out}
 fn trim_legacy(&self,days:u32)->Result<()>{if !self.protected{return Ok(());}let parent=self.path.parent().ok_or_else(||Error::new("LOG_DIRECTORY_CONFLICT","Missing protected parent"))?;trim_legacy_in_parent(parent,days)}
 fn trim(&mut self,days:u32,a:&Archive)->Result<()>{self.trim_legacy(days)?;let t=now();if t<1577836800000{return Err(Error::new("LOG_CLOCK_INVALID","Diagnostic clock unavailable"));}let earliest=t.saturating_sub(days as u64*86400000);let mut newest=0;
  for i in 0..self.slots{let (b,_)=self.load(i,true)?;if b.is_empty(){continue;}let values=self.decode(&b,a);let mut kept=Vec::new();for v in values{if v.unix_ms>=earliest&&v.unix_ms<=t.saturating_add(3600000){if v.unix_ms>=newest{newest=v.unix_ms;self.current=i;}let line=serde_json::to_vec(&v).map_err(|_|Error::new("LOG_WRITE_FAILED","Diagnostic encoding failed"))?;if kept.len()+line.len()+1<=SEGMENT{kept.extend(line);kept.push(b'\n');}}}if kept!=b{let (mut f,_)=self.open(i,true)?;f.set_len(0).map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?;f.write_all(&kept).and_then(|_|f.sync_data()).map_err(|e|Error::io("LOG_WRITE_FAILED",&e))?;}}
  Ok(())}
    fn append(&mut self, line: &[u8]) -> Result<bool> {
        let (mut f, _) = self.open(self.current, true)?;
        let rotate = !can_append(&mut f, line.len()).map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?;
        if rotate {
            self.current = (self.current + 1) % self.slots;
            f = self.open(self.current, true)?.0;
            f.set_len(0).map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?;
        }
        f.write_all(line)
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.sync_data())
            .map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?;
        Ok(rotate)
    }

    fn read(&self, a: &Archive) -> Result<Index> {
        let mut index = Index::default();
        // Rotation or missing file stamps can force a rebuild between trims.
        let t = now();
        let earliest = t.saturating_sub(a.days.load(Ordering::Acquire) as u64 * 86400000);
        for i in 0..self.slots {
            let (bytes, stamp) = self.load(i, true)?;
            let mut values = self.decode(&bytes, a);
            values.retain(|v| v.unix_ms >= earliest && v.unix_ms <= t.saturating_add(3600000));
            index.tail.merge(i, values);
            index.stamps.push(stamp);
            if i == self.current { index.active = bytes; }
        }
        Ok(index)
    }

    fn unchanged(&self, index: &Index) -> Result<bool> {
        for (i, old) in index.stamps.iter().enumerate() {
            let (bytes, stamp) = self.load(i, i == self.current)?;
            if i == self.current {
                if bytes != index.active { return Ok(false); }
            } else if stamp == Stamp::Unknown || stamp != *old {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn batch(&mut self, mut index: Option<Index>, pending: &mut Vec<LogEntry>,
             processed: &mut usize, a: &Archive) -> Result<Index> {
        let start = index.as_ref().map_or(0, |v| v.active.len());
        for entry in pending.drain(..) {
            let unix_ms = now();
            if unix_ms < 1577836800000 {
                a.dropped.fetch_add(1, Ordering::Relaxed);
            } else {
                let line = serde_json::to_vec(&Stored { schema: 1, unix_ms, entry })
                    .map_err(|_| Error::new("LOG_WRITE_FAILED", "Diagnostic encoding failed"))?;
                if line.len() + 1 > LINE {
                    a.dropped.fetch_add(1, Ordering::Relaxed);
                } else if self.append(&line)? {
                    index = None; // Overwrite can expose previously omitted rows.
                } else if let Some(v) = &mut index {
                    v.active.extend_from_slice(&line);
                    v.active.push(b'\n');
                }
            }
            *processed += 1;
        }
        if let Some(mut v) = index {
            if self.unchanged(&v)? {
                v.tail.merge(self.current, self.decode(&v.active[start..], a));
                return Ok(v);
            }
            // A replacement can bring back expired data. Apply retention
            // before rebuilding, except on filesystems without usable stamps
            // where ordinary appends already require a full read every time.
            if !v.stamps.contains(&Stamp::Unknown) {
                self.trim(a.days.load(Ordering::Acquire), a)?;
            }
        }
        self.read(a)
    }
}

fn segment_name(name: &str, slots: usize) -> bool {
    name.strip_prefix("events-")
        .and_then(|v| v.strip_suffix(".jsonl"))
        .is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<usize>().is_ok_and(|i| i < slots))
}

// Inspect only the last byte, on the same exclusive checked handle used
// to append. On success the cursor is at EOF, including for an empty file.
fn can_append(f: &mut (impl Read + std::io::Seek), bytes: usize) -> std::io::Result<bool> {
    use std::io::SeekFrom;
    let len = f.seek(SeekFrom::End(0))?;
    if len + bytes as u64 + 1 > SEGMENT as u64 {
        return Ok(false);
    }
    if len == 0 {
        return Ok(true);
    }
    f.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    f.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

#[test]
fn archive_segment_bounds_and_incomplete_line_rotation() {
    use std::io::Cursor;
    assert!(segment_name("events-094.jsonl", 95));
    for name in ["events-095.jsonl", "events-1.jsonl", "events-+01.jsonl", "events-001.jsonl.bak"] {
        assert!(!segment_name(name, 95));
    }
    assert!(can_append(&mut Cursor::new(Vec::new()), LINE - 1).unwrap());
    assert!(!can_append(&mut Cursor::new(b"partial"), 2).unwrap());
    let mut f = Cursor::new(vec![b'\n'; SEGMENT - 3]);
    assert!(!can_append(&mut f, 3).unwrap());
    assert!(can_append(&mut f, 2).unwrap());
    f.write_all(b"ok\n").unwrap();
    assert_eq!(f.into_inner().len(), SEGMENT);
}

#[cfg(test)]
mod tail_tests {
    use super::*;

    fn row(id: u64, unix_ms: u64) -> Stored {
        use crate::log_context::{Component, Context, Outcome, Phase};
        let mut meta = Context::new(Component::Gui, "startup", id, Phase::Complete, Outcome::Success);
        meta.instance = 1 + id % 3;
        let entry = serde_json::from_value(serde_json::json!({
            "seq": id % 5, "meta": meta, "time": "2026-01-01T00:00:00Z",
            "level": "info", "event": "host.startup"
        })).unwrap();
        assert!(crate::safe_log::valid_persistent(&entry));
        Stored { schema: 1, unix_ms, entry }
    }

    fn id(v: &Stored) -> u64 { v.entry.meta.as_ref().unwrap().operation_id }

    #[test]
    fn incremental_matches_stable_disk_sort_including_ties_at_cutoff() {
        let mut disk = vec![vec![]; 5];
        let mut tail = Tail::default();
        for batch in 0..24 {
            let slot = (4 + batch) % disk.len();
            let values: Vec<_> = (1..=53).map(|n| {
                let i = (batch * 53 + n) as u64;
                row(i, 1000 - i % 4)
            }).collect();
            disk[slot].extend(values.iter().cloned());
            tail.merge(slot, values);
            let mut expected: Vec<_> = disk.iter().flatten().collect();
            expected.sort_by_key(|v| (v.unix_ms, v.entry.meta.as_ref().unwrap().instance, v.entry.seq));
            let skip = expected.len().saturating_sub(512);
            assert_eq!(tail.omitted, skip as u64);
            assert_eq!(tail.rows.iter().map(|(_, v)| id(v)).collect::<Vec<_>>(),
                       expected[skip..].iter().map(|v| id(v)).collect::<Vec<_>>());
        }
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn append_reuses_tail_but_rotation_deletion_retention_and_failure_rebuild() {
        let path = std::env::temp_dir().join(format!("kat-archive-batch-{}-{}", std::process::id(), now()));
        std::fs::create_dir(&path).unwrap();
        let mut io = Files { path, protected: false, slots: 3, current: 0 };
        let a = Archive { tx: mpsc::sync_channel(1).0, days: AtomicU32::new(7), dropped: 0.into(),
            failed: 0.into(), suppressed: 0.into(), gate: Mutex::default(), cache: Mutex::default() };
        let put = |path, v| std::fs::write(path, format!("{}\n", serde_json::to_string(&v).unwrap())).unwrap();
        let ids = |idx: &Index| idx.tail.rows.iter().map(|(_, v)| id(v)).collect::<Vec<_>>();
        let t = now();
        put(io.name(0), row(1, t - 2 * 86400000));
        put(io.name(1), row(2, t - 10000));
        put(io.name(2), row(3, t - 1000));
        io.scan().unwrap();
        io.trim(7, &a).unwrap();
        let mut index = io.read(&a).unwrap();
        let first = index.tail.rows[0].1.clone();
        index = io.batch(Some(index), &mut vec![row(4, 0).entry], &mut 0, &a).unwrap();
        assert_eq!(ids(&index), [1, 2, 3, 4]);
        assert!(Arc::ptr_eq(&first, &index.tail.rows[0].1));

        a.days.store(1, Ordering::Release);
        io.trim(1, &a).unwrap();
        index = io.batch(None, &mut vec![], &mut 0, &a).unwrap();
        assert_eq!(ids(&index), [2, 3, 4]);
        std::fs::remove_file(io.name(1)).unwrap();
        index = io.batch(Some(index), &mut vec![], &mut 0, &a).unwrap();
        assert_eq!(ids(&index), [3, 4]);
        // Same-length replacement of the active file cannot retain its old rows.
        let bytes = std::str::from_utf8(&index.active).unwrap().replace("\"operation_id\":3", "\"operation_id\":5");
        std::fs::write(io.name(2), bytes).unwrap();
        index = io.batch(Some(index), &mut vec![], &mut 0, &a).unwrap();
        assert_eq!(ids(&index), [5, 4]);
        put(io.name(1), row(1, t - 2 * 86400000));
        index = io.batch(Some(index), &mut vec![], &mut 0, &a).unwrap();
        assert_eq!(ids(&index), [5, 4]);

        put(io.name(0), row(6, t - 2000));
        index = io.read(&a).unwrap();
        OpenOptions::new().append(true).open(io.name(2)).unwrap().write_all(b"partial").unwrap();
        index = io.batch(Some(index), &mut vec![row(7, 0).entry], &mut 0, &a).unwrap();
        assert_eq!(io.current, 0);
        let mut present = ids(&index);
        present.sort_unstable(); // Wall clock appends may share a millisecond.
        assert_eq!(present, [4, 5, 7]);
        // A sealed-file check fails after the next append has already synced.
        std::fs::remove_file(io.name(1)).unwrap();
        std::fs::hard_link(io.name(2), io.name(1)).unwrap();
        let mut processed = 0;
        assert!(io.batch(Some(index), &mut vec![row(8, 0).entry], &mut processed, &a).is_err());
        assert_eq!(processed, 1);
        std::fs::remove_file(io.name(1)).unwrap();
        a.days.store(7, Ordering::Release);
        io.trim(7, &a).unwrap();
        index = io.batch(None, &mut vec![], &mut 0, &a).unwrap();
        let mut present = ids(&index);
        present.sort_unstable();
        assert_eq!(present, [4, 5, 7, 8]);
        assert_eq!(index.tail.omitted, 0);
        std::fs::remove_dir_all(&io.path).unwrap();
    }
}

fn is_service_orphan_temp(name: &str) -> bool {
    crate::fs_atomic::is_atomic_temp_for(name, "network-last-error.json")
        || crate::fs_atomic::is_atomic_temp_for(name, "diagnostic-retention.json")
}

fn trim_legacy_candidate(path: &std::path::Path, days: u32, is_temp: bool) -> Result<()> {
    let max_age = Duration::from_secs(days as u64 * 86400);
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x00200000).share_mode(1 | 4);
    }
    #[cfg(all(unix, target_os = "linux"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(0x20000);
    }
    let f = match o.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        #[cfg(windows)]
        Err(e) if is_temp && e.raw_os_error() == Some(32) => {
            use std::os::windows::fs::MetadataExt;
            let m = match std::fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(Error::io("LOG_WRITE_FAILED", &err)),
            };
            if !m.is_file() || m.file_attributes() & 0x400 != 0 || m.len() > 1024 * 1024 {
                return Err(Error::new(
                    "LOG_DIRECTORY_CONFLICT",
                    "Unsafe legacy diagnostic retained",
                ));
            }
            let expired = m
                .modified()
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .is_some_and(|age| age > max_age);
            if !expired {
                return Ok(());
            }
            return Err(Error::io("LOG_WRITE_FAILED", &e));
        }
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(40) {
                return Err(Error::new(
                    "LOG_DIRECTORY_CONFLICT",
                    "Unsafe legacy diagnostic retained",
                ));
            }
            return Err(Error::io("LOG_WRITE_FAILED", &e));
        }
    };
    let m = f.metadata().map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?;
    #[cfg(windows)]
    {
        use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
        let mut info =
            windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
        if !m.is_file()
            || m.file_attributes() & 0x400 != 0
            || m.len() > 1024 * 1024
            || unsafe {
                windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle(
                    f.as_raw_handle(),
                    &mut info,
                )
            } == 0
            || info.nNumberOfLinks != 1
        {
            return Err(Error::new(
                "LOG_DIRECTORY_CONFLICT",
                "Unsafe legacy diagnostic retained",
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !m.is_file()
            || m.file_type().is_symlink()
            || m.len() > 1024 * 1024
            || m.nlink() != 1
        {
            return Err(Error::new(
                "LOG_DIRECTORY_CONFLICT",
                "Unsafe legacy diagnostic retained",
            ));
        }
    }
    let expired = m
        .modified()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age > max_age);
    drop(f);
    if expired {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if is_temp && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io("LOG_WRITE_FAILED", &e)),
        }
    }
    Ok(())
}

fn trim_legacy_in_parent(parent: &std::path::Path, days: u32) -> Result<()> {
    for name in ["network-last-error.json", "network-last-error.next"] {
        trim_legacy_candidate(&parent.join(name), days, false)?;
    }
    for entry in std::fs::read_dir(parent).map_err(|e| Error::io("LOG_WRITE_FAILED", &e))? {
        let entry = entry.map_err(|e| Error::io("LOG_WRITE_FAILED", &e))?;
        let raw_name = entry.file_name();
        let Some(name) = raw_name.to_str() else {
            continue;
        };
        if is_service_orphan_temp(name) {
            trim_legacy_candidate(&entry.path(), days, true)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod legacy_trim_tests {
    use super::*;

    fn set_age(path: &std::path::Path, age: Duration) {
        let at = SystemTime::now() - age;
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(at))
            .unwrap();
    }

    #[test]
    fn trims_expired_legacy_and_matching_orphan_temps_without_touching_live_state() {
        let parent = std::env::temp_dir().join(format!("kat-safe-archive-trim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        std::fs::create_dir_all(parent.join("DiagnosticSafe")).unwrap();

        let expired_err = parent.join("network-last-error.json");
        let expired_next = parent.join("network-last-error.next");
        let expired_err_tmp =
            parent.join(".network-last-error.json.tmp-500-1-0123456789abcdef0123456789abcdef");
        let expired_ret_tmp =
            parent.join(".diagnostic-retention.json.tmp-500-2-fedcba9876543210fedcba9876543210");
        let fresh_err_tmp =
            parent.join(".network-last-error.json.tmp-500-3-11111111111111111111111111111111");
        let live_retention = parent.join("diagnostic-retention.json");
        let live_binding = parent.join("binding.json");
        let foreign_binding_tmp =
            parent.join(".binding.json.tmp-500-4-22222222222222222222222222222222");

        for p in [
            &expired_err,
            &expired_next,
            &expired_err_tmp,
            &expired_ret_tmp,
            &fresh_err_tmp,
            &live_retention,
            &live_binding,
            &foreign_binding_tmp,
        ] {
            std::fs::write(p, br#"{"days":7}"#).unwrap();
        }
        let eight_days = Duration::from_secs(8 * 86400 + 60);
        for p in [
            &expired_err,
            &expired_next,
            &expired_err_tmp,
            &expired_ret_tmp,
            &live_retention,
            &live_binding,
            &foreign_binding_tmp,
        ] {
            set_age(p, eight_days);
        }

        trim_legacy_in_parent(&parent, 7).unwrap();

        assert!(!expired_err.exists());
        assert!(!expired_next.exists());
        assert!(!expired_err_tmp.exists());
        assert!(!expired_ret_tmp.exists());
        assert!(fresh_err_tmp.exists(), "fresh temp must not be removed");
        assert!(live_retention.exists(), "active retention config must remain");
        assert!(live_binding.exists(), "binding.json must remain");
        assert!(foreign_binding_tmp.exists(), "unrelated atomic temp must remain");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = parent.with_extension("outside");
            std::fs::write(&outside, b"keep").unwrap();
            let evil_tmp =
                parent.join(".diagnostic-retention.json.tmp-500-9-33333333333333333333333333333333");
            symlink(&outside, &evil_tmp).unwrap();
            assert_eq!(
                trim_legacy_in_parent(&parent, 7).unwrap_err().code,
                "LOG_DIRECTORY_CONFLICT"
            );
            assert!(outside.exists());
            std::fs::remove_file(&evil_tmp).unwrap();
            std::fs::remove_file(&outside).unwrap();
        }

        std::fs::remove_dir_all(&parent).unwrap();
    }
}
