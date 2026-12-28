use crate::{error::{Error,Result},ownership::{self,ProxyValue,ProxyChange,ProxyJournal}};
use super::identity::{self,wide,Handle};
use std::{path::PathBuf,mem::size_of};
use windows_sys::Win32::{Foundation::*,Networking::WinInet::*,System::Threading::*};
#[repr(C)]struct RasEntry {size:u32,name:[u16;257],flags:u32,phonebook:[u16;261]}
#[link(name="rasapi32")]
extern "system"{fn RasEnumEntriesW(reserved:*const u16,phonebook:*const u16,entries:*mut RasEntry,bytes:*mut u32,count:*mut u32)->u32;}
fn connections()->Result<Vec<Option<String>>>{unsafe{
 let mut bytes=size_of::<RasEntry>() as u32;let mut count=0;let mut entries:Vec<RasEntry>=vec![std::mem::zeroed()];entries[0].size=size_of::<RasEntry>() as u32;
 let mut rc=RasEnumEntriesW(std::ptr::null(),std::ptr::null(),entries.as_mut_ptr(),&mut bytes,&mut count);
 if rc==603 {if bytes>1024*1024{return Err(Error::new("PROXY_CONNECTIONS","Too many user connections"));}entries=(0..(bytes as usize/size_of::<RasEntry>()+1)).map(|_|{let mut e:RasEntry=std::mem::zeroed();e.size=size_of::<RasEntry>() as u32;e}).collect();rc=RasEnumEntriesW(std::ptr::null(),std::ptr::null(),entries.as_mut_ptr(),&mut bytes,&mut count);}
 if rc!=0 || count>127{return Err(Error::new("PROXY_CONNECTIONS","Cannot enumerate per-user connections"));}
 let mut out=vec![None];for e in entries.iter().take(count as usize){out.push(Some(identity::string(e.name.as_ptr())));}Ok(out)
}}
pub fn query(connection:&Option<String>)->Result<ProxyValue>{unsafe{
 let codes=[INTERNET_PER_CONN_FLAGS,INTERNET_PER_CONN_FLAGS_UI,INTERNET_PER_CONN_PROXY_SERVER,INTERNET_PER_CONN_PROXY_BYPASS,INTERNET_PER_CONN_AUTOCONFIG_URL,INTERNET_PER_CONN_AUTODISCOVERY_FLAGS];
 let mut options:Vec<INTERNET_PER_CONN_OPTIONW>=codes.iter().map(|c|INTERNET_PER_CONN_OPTIONW{dwOption:*c,Value:Default::default()}).collect();
 let mut c=connection.as_ref().map(|s|wide(s));
 let mut list=INTERNET_PER_CONN_OPTION_LISTW{dwSize:size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,pszConnection:c.as_mut().map_or(std::ptr::null_mut(),|v|v.as_mut_ptr()),dwOptionCount:options.len() as u32,dwOptionError:0,pOptions:options.as_mut_ptr()};
 let mut n=size_of_val(&list) as u32;
 let ok=InternetQueryOptionW(std::ptr::null(),INTERNET_OPTION_PER_CONNECTION_OPTION,(&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),&mut n);
 let native=if ok==0{Some(GetLastError())}else{None};
 let value=ProxyValue{flags:options[0].Value.dwValue,flags_ui:options[1].Value.dwValue,server:identity::string(options[2].Value.pszValue),bypass:identity::string(options[3].Value.pszValue),pac:identity::string(options[4].Value.pszValue),autodiscovery_flags:options[5].Value.dwValue};
 for o in &options[2..5]{if !o.Value.pszValue.is_null(){GlobalFree(o.Value.pszValue.cast());}}
 if ok==0{return Err(Error::new("PROXY_QUERY","Cannot query full per-connection proxy state").native(native.unwrap()));}Ok(value)
}}
pub fn apply(connection:&Option<String>,value:&ProxyValue)->Result<()>{unsafe{
 let mut c=connection.as_ref().map(|s|wide(s));let mut server=wide(&value.server);let mut bypass=wide(&value.bypass);let mut pac=wide(&value.pac);
 let mut options=[
 INTERNET_PER_CONN_OPTIONW{dwOption:INTERNET_PER_CONN_FLAGS,Value:INTERNET_PER_CONN_OPTIONW_0{dwValue:value.flags_ui}},
 INTERNET_PER_CONN_OPTIONW{dwOption:INTERNET_PER_CONN_PROXY_SERVER,Value:INTERNET_PER_CONN_OPTIONW_0{pszValue:server.as_mut_ptr()}},
 INTERNET_PER_CONN_OPTIONW{dwOption:INTERNET_PER_CONN_PROXY_BYPASS,Value:INTERNET_PER_CONN_OPTIONW_0{pszValue:bypass.as_mut_ptr()}},
 INTERNET_PER_CONN_OPTIONW{dwOption:INTERNET_PER_CONN_AUTOCONFIG_URL,Value:INTERNET_PER_CONN_OPTIONW_0{pszValue:pac.as_mut_ptr()}},
 INTERNET_PER_CONN_OPTIONW{dwOption:INTERNET_PER_CONN_AUTODISCOVERY_FLAGS,Value:INTERNET_PER_CONN_OPTIONW_0{dwValue:value.autodiscovery_flags}},];
 let list=INTERNET_PER_CONN_OPTION_LISTW{dwSize:size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,pszConnection:c.as_mut().map_or(std::ptr::null_mut(),|v|v.as_mut_ptr()),dwOptionCount:options.len() as u32,dwOptionError:0,pOptions:options.as_mut_ptr()};
 if InternetSetOptionW(std::ptr::null(),INTERNET_OPTION_PER_CONNECTION_OPTION,(&list as *const INTERNET_PER_CONN_OPTION_LISTW).cast(),size_of_val(&list) as u32)==0{return Err(Error::new("PROXY_SET","Cannot change per-user proxy settings").native(GetLastError()));}
 if InternetSetOptionW(std::ptr::null(),INTERNET_OPTION_SETTINGS_CHANGED,std::ptr::null(),0)==0 || InternetSetOptionW(std::ptr::null(),INTERNET_OPTION_REFRESH,std::ptr::null(),0)==0{return Err(Error::new("PROXY_REFRESH","Proxy settings changed but refresh failed").native(GetLastError()));}Ok(())
}}
pub struct ProxyLock(Handle);
impl Drop for ProxyLock {fn drop(&mut self){unsafe{ReleaseMutex(self.0.0);}}}
fn lock()->Result<ProxyLock>{lock_with_timeout(10000)}
fn lock_with_timeout(timeout:u32)->Result<ProxyLock>{unsafe{let id=identity::current()?;let name=wide(&format!("Global\\KatProxy-{}",id.sid));let h=Handle(CreateMutexW(std::ptr::null(),0,name.as_ptr()));if h.0.is_null(){return Err(Error::new("PROXY_LOCK","Cannot lock proxy ownership"));}let r=WaitForSingleObject(h.0,timeout);if r!=WAIT_OBJECT_0&&r!=WAIT_ABANDONED{return Err(Error::new("PROXY_BUSY","Proxy recovery is busy"));}Ok(ProxyLock(h))}}
// The transaction is shared with the deterministic OS-boundary tests.
include!("proxy_transaction.rs");

// Read only: never enable/restore settings to discover a download route.
pub fn bootstrap_endpoint()->Result<crate::error::bootstrap_proxy::Endpoint>{
 let _lock=lock().map_err(|_|crate::error::bootstrap_proxy::failure("proxy_read_failed",false))?;
 let profiles=connections().map_err(|_|crate::error::bootstrap_proxy::failure("proxy_read_failed",false))?;
 let value=query(&None).map_err(|_|crate::error::bootstrap_proxy::failure("proxy_read_failed",false))?;
 crate::error::bootstrap_proxy::parse(&value.server,value.flags,value.flags_ui,&value.pac,profiles.len())
}
