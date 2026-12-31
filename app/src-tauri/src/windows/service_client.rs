use crate::{
    error::{Error, Result},
    service_protocol::ServiceRequest,
    update_handoff_protocol::{
        run_bridge_elevation, BridgeBoundary, BridgeOutcome, BridgePoll, BridgeRequest, Prepare,
    },
};
use super::{scm,pipe,identity::{self,Handle},security,network::{BaseRecovery,NetworkController,SwitchStatus,ServiceStatus,NetworkStatus,reported_tun},update_handoff::{self,BridgeListener}};
use crate::tun_diagnostics::{Stage,Change,Phase,Detail,Snapshot,Log};
use std::{time::Duration,sync::atomic::Ordering};use serde_json::{json,Value};
// This is only a local rejection of a known-untrusted GUI location, not an
// authorization grant. The server still verifies SID/session/process/path/PID.
fn installed_gui_path(exe:&std::path::Path,root:&std::path::Path)->Result<()>{
 if !security::same_path(exe,&root.join("kat-desktop.exe")){return Err(Error::new("INSTALL_RELAUNCH_REQUIRED","服务已安装，请退出后从已安装目录启动Kat"));}Ok(())
}
fn require_installed_gui()->Result<()>{let exe=std::env::current_exe().map_err(|e|Error::io("HOST_PATH",&e))?;installed_gui_path(&exe,&identity::install_root()?)}
pub async fn call(request:ServiceRequest)->Result<Value>{let start=std::time::Instant::now();let result=tokio::task::spawn_blocking(move||{let(_,running,pid)=scm::query()?;if !running{return Err(Error::new("SERVICE_NOT_READY","Install and start the network service first"));}require_installed_gui()?;pipe::client(&request,pid)}).await.map_err(|_|Error::new("SERVICE_FAILED","Service operation was interrupted"))?;if result.is_err(){crate::safe_log::observed_result(crate::log_context::Component::Gui,"diagnostics.collect","ipc_request","service_pipe",start,&result,None);}result}
pub async fn status(error:Option<String>,network:&NetworkController)->Result<(SwitchStatus,ServiceStatus)>{
 let(installed,running,_)=match scm::query(){Ok(s)=>s,Err(e)=>return Ok((SwitchStatus::error(&e.code),ServiceStatus{installed:false,running:false,state:"error".into()}))};let service=ServiceStatus{installed,running,state:if !installed{"absent"}else if running{"running"}else{"stopped"}.into()};
 // Preserve SCM truth even when this GUI must be relaunched. Do not poll a
 // product pipe from a location the server is guaranteed to reject.
 if installed{if let Err(e)=require_installed_gui(){return Ok((SwitchStatus::error(&e.code),service));}}
 let mut tun=SwitchStatus::off();
 if let Some(core)=&network.core{if core.elevated(){match core.request("network.tun.status",json!({}),Duration::from_secs(5)).await{Ok(s)=>tun=reported_tun(&s),Err(e)=>tun=SwitchStatus::error(&e.code)}}}
 if running&&network.tun_engaged.load(Ordering::SeqCst)&&matches!(network.core.as_ref().map(|c|c.life().borrow().clone()),Some(crate::supervisor::Life::Exited(_))){tun=SwitchStatus::error("RECOVERY_PENDING");}
 if let Some(error)=error{tun.error=Some(error);tun.state="error".into();}Ok((tun,service))
}

include!("tun_operation.rs");

async fn discard_startup_candidate(pre: Option<(crate::supervisor::Supervisor, String)>) {
    if let Some((next, lease)) = pre {
        let _ = next.terminate(Duration::from_secs(5)).await;
        super::elevated::abort(&lease).await;
    }
}

impl NetworkController {
 pub(super) fn observe_tun(&self,v:&Value){
  let Some(raw)=v.get("tun_diagnostics")else{return;};
  // Reject only malformed observation, never change the network result/policy.
  let Ok(s)=serde_json::from_value::<Snapshot>(raw.clone())else{return;};
  if s.instance==0||s.instance>9007199254740991||s.entries.len()>32||s.entries.iter().any(|e|e.seq==0||e.seq>9007199254740991||!crate::safe_log::valid_time(&e.time))||s.entries.windows(2).any(|e|e[0].seq>=e[1].seq){return;}
  let mut seen=self.tun_seen.lock().unwrap();if seen.0!=s.instance{*seen=(s.instance,0);}
  for e in s.entries{if e.seq<=seen.1{continue;}seen.1=e.seq;self.events.lock().unwrap().tun(e.time,&e.code,Log{source_instance:s.instance,source_seq:e.seq,primary_id:e.primary_id,attempt:self.tun_attempt.load(Ordering::SeqCst),phase:e.phase,detail:e.detail});}
 }
 fn tun_failure(&self,phase:Phase,e:&Error,stage:Stage){self.events.lock().unwrap().tun(crate::safe_log::timestamp(std::time::SystemTime::now()),&e.code,Log{source_instance:crate::log_context::instance(),source_seq:0,primary_id:None,attempt:self.tun_attempt.load(Ordering::SeqCst),phase,detail:e.tun.clone().unwrap_or_else(||Detail::new(stage,Change::Unknown))});}
 async fn tun_service(&self,request:ServiceRequest)->Result<Value>{let r=call(request).await;if let Ok(v)=&r{self.observe_tun(v);}r}

 async fn tun_enable_unlocked(&self)->Result<()>{
  security::require_installed()?;let core=self.core.as_ref().ok_or_else(||Error::new("CORE_NOT_READY","Core unavailable"))?;
  let intent=if core.elevated(){None}else{super::proxy::handover_intent()?};
  let attempted=std::sync::atomic::AtomicBool::new(false);
  let elevated=core.ensure_elevated(|next,epoch|{attempted.store(true,Ordering::SeqCst);let mut owned=self.watchdog.lock().unwrap();if let Some(child)=owned.as_mut(){if matches!(child.try_wait(),Ok(None)){super::watchdog::rebind(child,next.pid(),next.creation_stamp(),epoch)?;}else if intent.is_some(){return Err(Error::new("WATCHDOG_EXITED","System proxy recovery monitor is unavailable"));}}else if intent.is_some(){return Err(Error::new("WATCHDOG_EXITED","System proxy recovery monitor is unavailable"));}Ok(())}).await.map_err(|e|crate::tun_diagnostics::failure(e,Stage::CoreHandover));
  if let Err(primary)=elevated{
   // begin/UAC cancellation never invoked rebind: preserve the old monitor and
   // HKCU exactly. After ANY attempted rebind, an error cannot infer ownership.
   if attempted.load(Ordering::SeqCst){if let Err(recovery)=self.recover_handover_proxy_unlocked(intent.as_ref()).await{*self.proxy_error.lock().unwrap()=Some(recovery.code);return Err(Error::new("HANDOVER_PROXY_RECOVERY_PENDING","TUN activation failed and proxy recovery is not confirmed; network remains in recovery"));}}
   return Err(primary)
  }

  self.prepare_commit_tun_unlocked(core).await
 }
 async fn prepare_commit_tun_unlocked(&self,core:&crate::core_process::CoreProcess)->Result<()>{
  let hello=core.hello().await?;if !hello["capabilities"].as_array().is_some_and(|a|a.iter().any(|v|v=="network.tun-core.v1")){return Err(Error::new("TUN_UNSUPPORTED","Authenticated core TUN role is unavailable"))}
  // Cleanup ownership starts before prepare, but is not evidence of a route commit.
  self.tun_commit_confirmed.store(false,Ordering::SeqCst);
  self.tun_engaged.store(true,Ordering::SeqCst);
  let prepared=core.request("network.tun.prepare",json!({}),Duration::from_secs(70)).await.map_err(|e|crate::tun_diagnostics::failure(e,Stage::CorePrepare))?;
  let token=prepared["token"].as_u64().filter(|n|*n!=0).ok_or_else(||Error::new("TUN_NOT_READY","Core TUN readiness was not confirmed"))?;
  let status=core.request("network.tun.commit",json!({"token":token}),Duration::from_secs(70)).await.map_err(|e|crate::tun_diagnostics::failure(e,Stage::CoreCommit))?;
  if status["enabled"]!=true{return Err(Error::new("TUN_NOT_READY","Core TUN route commit was not confirmed"))};
  self.confirm_tun_commit(&status);
  Ok(())
 }
 pub(super) async fn tun_recover_owned_unlocked(&self)->Result<()>{
  self.desired_tun.store(false,Ordering::SeqCst);
  if let Some(core)=&self.core{if core.elevated()&&!matches!(*core.life().borrow(),crate::supervisor::Life::Exited(_)){
   let state=core.request("network.tun.disable",json!({}),Duration::from_secs(50)).await?;
   if !tun_withdrawn(&state) {
    self.tun_engaged.store(true,Ordering::SeqCst);
    return Err(Error::new("RECOVERY_PENDING","上一次 TUN 清理尚未完成，请稍后再开启"));
   }
   self.tun_engaged.store(false,Ordering::SeqCst);return Ok(())
  }}
  if self.tun_engaged.load(Ordering::SeqCst){let state=call(ServiceRequest::Status).await?;if state.pointer("/core_tun_recovery/cleanup_complete")!=Some(&Value::Bool(true)){return Err(Error::new("RECOVERY_PENDING","Service must finish exact-exit core TUN recovery"))}}
  self.tun_engaged.store(false,Ordering::SeqCst);Ok(())
 }
 pub(super) async fn tun_disable_unlocked(&self)->Result<()>{self.tun_recover_owned_unlocked().await}
 pub async fn install(&self,uninstall:bool,store:&crate::user_store::Store)->Result<NetworkStatus>{
  let _lock=self.operation.lock().await;
  // Host control + operation serialize this check with both explicit and monitor changes.
  if uninstall{crate::lifecycle::ensure_service_uninstall_allowed(self.has_owned_tun_session(),store)?;}
  self.ensure_core_mutation_settled().await?;
  if !uninstall{let exe=std::env::current_exe().map_err(|e|Error::io("HOST_PATH",&e))?;if security::same_path(exe.parent().unwrap_or(std::path::Path::new("")),&identity::install_root()?){return Err(crate::installer_update::gui_running());}}
  self.cancel_base_recovery();
  proxy_restore_and_tun(self).await?;
  tokio::task::spawn_blocking(move||elevate(uninstall)).await.map_err(|_|Error::new("INSTALL_INTERRUPTED","Installer was interrupted"))??;self.status_unlocked().await
 }
 
 // One sender for both the immediate settings receipt and periodic retry.
 // Re-read after acquiring the lock. A failed reply may follow a committed
 // service write, so even returning to the prior value needs confirmation.
 pub(crate) async fn sync_retention(&self) -> Result<()> {
    static CONFIRMED: tokio::sync::Mutex<Option<(u32, u32)>> = tokio::sync::Mutex::const_new(None);
    let mut confirmed = CONFIRMED.lock().await;
    let prior = confirmed.take();
    let (_, running, pid) = scm::query()?;
    if !running { return Ok(()); }
    let days = crate::safe_archive::retention_days();
    if prior != Some((pid, days)) {
        self.tun_service(ServiceRequest::LogRetention { days }).await?;
    }
    *confirmed = Some((pid, days));
    Ok(())
 }

 pub async fn monitor(self:std::sync::Arc<Self>,feedback:impl Fn(Error)+Send+Sync+'static,phase:impl Fn(bool)+Send+Sync+'static){
  loop{tokio::time::sleep(Duration::from_secs(1)).await;
   let _ = self.sync_retention().await;
   if let Some(e)=self.monitor_once(&phase).await{feedback(e);}}
 }
 pub async fn startup_tun(&self,control:&tokio::sync::Mutex<()>,quitting:&std::sync::atomic::AtomicBool,app_restarting:&std::sync::atomic::AtomicBool)->Result<NetworkStatus>{
  let Some(attempt)=self.begin_startup_tun_attempt() else{return self.status().await;};
  security::require_installed()?;
  let core=self.core.as_ref().ok_or_else(||Error::new("CORE_NOT_READY","Core unavailable"))?;
  let guard=self.enable_fallback_guard();
  let launch=core.begin_startup_elevation().await.map_err(|e|crate::tun_diagnostics::failure(e,Stage::CoreHandover));
  let _control=control.lock().await;
  let _lock=self.operation.lock().await;
  // UAC ran outside both locks. A later explicit switch owns the intent,
  // even if this earlier launch is only now returning an error.
  if !self.current_startup_tun_attempt(attempt) {
   if let Ok(pre)=launch{discard_startup_candidate(pre).await;}
   return self.status_unlocked().await;
  }
  let pre=match launch{
   Ok(p)=>p,
   Err(e)=>{
    self.tun_failure(Phase::ExplicitEnable,&e,Stage::EnablePrepare);
    self.tun_safety_stop.store(true,Ordering::SeqCst);*self.tun_error.lock().unwrap()=Some(e.code.clone());
    return Err(e);
   }
  };
  let admission=async {
   if quitting.load(Ordering::SeqCst)||app_restarting.load(Ordering::SeqCst){return Err(Error::new("CORE_BUSY","Application is quitting or restarting"));}
   self.ensure_core_mutation_settled().await?;
   self.before_tun_enable_unlocked().await
  }.await;
  if !matches!(admission,Ok(true)){
   discard_startup_candidate(pre).await;
   admission?;
   return self.status_unlocked().await;
  }
  self.base_recovery.lock().unwrap().take();
  self.proxy_declined.store(false,Ordering::SeqCst);
  self.tun_fallback_ready.store(false,Ordering::SeqCst);
  self.desired_tun.store(true,Ordering::SeqCst);self.tun_safety_stop.store(false,Ordering::SeqCst);
  let result=async{
   // finish_startup_elevation has not taken ownership yet.
   let intent=if core.elevated(){None}else{match super::proxy::handover_intent(){
    Ok(intent)=>intent,
    Err(e)=>{discard_startup_candidate(pre).await;return Err(e);}
   }};
   let attempted=std::sync::atomic::AtomicBool::new(false);
   let elevated=core.finish_startup_elevation(pre,|next,epoch|{attempted.store(true,Ordering::SeqCst);let mut owned=self.watchdog.lock().unwrap();if let Some(child)=owned.as_mut(){if matches!(child.try_wait(),Ok(None)){super::watchdog::rebind(child,next.pid(),next.creation_stamp(),epoch)?;}else if intent.is_some(){return Err(Error::new("WATCHDOG_EXITED","System proxy recovery monitor is unavailable"));}}else if intent.is_some(){return Err(Error::new("WATCHDOG_EXITED","System proxy recovery monitor is unavailable"));}Ok(())}).await.map_err(|e|crate::tun_diagnostics::failure(e,Stage::CoreHandover));
   if let Err(primary)=elevated{
    if attempted.load(Ordering::SeqCst){if let Err(recovery)=self.recover_handover_proxy_unlocked(intent.as_ref()).await{*self.proxy_error.lock().unwrap()=Some(recovery.code);return Err(Error::new("HANDOVER_PROXY_RECOVERY_PENDING","TUN activation failed and proxy recovery is not confirmed; network remains in recovery"));}}
    return Err(primary)
   }
   self.prepare_commit_tun_unlocked(core).await
  }.await;
  if result.as_ref().is_err_and(|e|e.code=="WAITING_NETWORK"){self.tun_engaged.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;return self.status_unlocked().await;}
  if result.as_ref().is_err_and(|e|e.code=="RECOVERY_PENDING"){self.desired_tun.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;return Err(result.unwrap_err());}
  if let Err(e)=&result{
   self.arm_failed_enable(e,guard);
   self.tun_failure(Phase::ExplicitEnable,e,Stage::EnablePrepare);
   self.tun_safety_stop.store(true,Ordering::SeqCst);*self.tun_error.lock().unwrap()=Some(e.code.clone());
   if let Err(recovery)=self.tun_failed_base_unlocked().await.map_err(|e|crate::tun_diagnostics::failure(e,Stage::BaseRecovery)){self.tun_failure(Phase::Cleanup,&recovery,Stage::Cleanup);return Err(recovery);}
  }else{*self.tun_error.lock().unwrap()=None;}
  result?;self.status_unlocked().await
 }
}
async fn proxy_restore_and_tun(n:&NetworkController)->Result<()>{let p=n.restore_proxy_unlocked();let t=n.tun_disable_unlocked().await;p?;t}

enum InstallerRequest<'a> {
    Service { uninstall: bool },
    SetupInstall(&'a str),
    SetupUninstall,
    SetupRecover,
}

fn spawn_elevated_installer(request:InstallerRequest<'_>,report_path:&std::path::Path)->Result<Handle>{use windows_sys::Win32::{UI::{Shell::*,WindowsAndMessaging::*},System::Threading::*,Foundation::*};use std::os::windows::ffi::OsStrExt;
 let (setup, action, root) = match request {
     InstallerRequest::Service { uninstall } => (false, if uninstall { "--uninstall" } else { "--install" }, None),
     InstallerRequest::SetupInstall(root) => (true, "--setup-install", Some(root)),
     InstallerRequest::SetupUninstall => (true, "--setup-uninstall", None),
     InstallerRequest::SetupRecover => (true, "--setup-recover", None),
 };
 let exe=std::env::current_exe().map_err(|e|Error::io("INSTALL_PATH",&e))?;let helper=if setup{exe.parent().ok_or_else(||Error::new("INSTALL_PATH","无效的安装引导路径"))?.join("kat-install-helper.exe")}else{let r=super::install_location::read()?.ok_or_else(||Error::new("INSTALL_REGISTRATION","请先使用 Kat Setup 安装程序"))?;let p=super::install_location::service_root()?.join("kat-network-service.exe");if r.schema==2{security::verify_approved(&r,&p,"kat-network-service.exe")?;}p};
 let path:Vec<u16>=helper.as_os_str().encode_wide().chain(Some(0)).collect();let verb=identity::wide("runas");
 let suffix=if let Some(root)=root{crate::install_location::validate(root)?;format!(" --root \"{root}\"")}else{String::new()};
 let args=identity::wide(&format!("{} --gui {} --stamp {}{}",action,std::process::id(),identity::process_stamp(unsafe{GetCurrentProcess()})?,suffix));
 let mut info=SHELLEXECUTEINFOW::default();info.cbSize=std::mem::size_of_val(&info)as u32;info.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;info.lpVerb=verb.as_ptr();info.lpFile=path.as_ptr();info.lpParameters=args.as_ptr();info.nShow=SW_SHOWNORMAL;info.hwnd=identity::uac_owner();
 match std::fs::remove_file(report_path){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(Error::io("INSTALL_RESULT_PREPARE",&e))}
 let shell_return=unsafe{ShellExecuteExW(&mut info)};
 let shell_error=unsafe{GetLastError()};
 let shell_hinst=info.hInstApp as isize;let shell_process=!info.hProcess.is_null();
 if shell_return==0{return Err(crate::installer_result::elevation_failure(shell_return,shell_error,shell_hinst,shell_process));}
 let p=Handle(info.hProcess);if p.0.is_null(){return Err(Error::new("INSTALL_TIMEOUT","无法确认安装程序状态；不要并发重试"));}
 Ok(p)
}

const MAX_HELPER_WAIT_ROUNDS: usize = 5;

fn finish_elevated_installer(p:Handle,report_path:&std::path::Path)->Result<()>{use windows_sys::Win32::{System::Threading::*,Foundation::*};
 // Bounded wait (max 5 * 120s = 10 min) prevents hung helper processes from leaking threads forever.
 let mut finished=false;
 for _ in 0..MAX_HELPER_WAIT_ROUNDS {
  match unsafe{WaitForSingleObject(p.0,120_000)}{
   WAIT_OBJECT_0=>{finished=true;break;},
   WAIT_TIMEOUT=>continue,
   _=>return Err(Error::new("INSTALL_TIMEOUT","无法确认安装程序已结束，保留恢复材料，勿并发重试")),
  }
 }
 if !finished{return Err(Error::new("INSTALL_TIMEOUT","安装辅助进程等待超时（超过 10 分钟），已保留恢复材料，请勿并发重试"));}
 let mut code=0;if unsafe{GetExitCodeProcess(p.0,&mut code)}==0{return Err(Error::new("INSTALL_FAILED","无法读取安装程序退出状态，请刷新服务状态"));}
 if code==crate::installer_result::EXIT_REPORT_FAILED||code==crate::installer_result::EXIT_REPORT_IDENTITY{return crate::installer_result::completion(code,None);}
 let report=crate::ownership::load::<crate::installer_result::InstallerOutcome>(report_path).map_err(|_|Error::new("INSTALL_RESULT_READ","无法读取安装程序执行结果，请刷新服务状态"))?;
 if let Some(fw)=report.as_ref().and_then(|r|r.firewall_error.as_ref()){crate::safe_log::firewall_failure(fw);}
 crate::installer_result::completion(code,report)
}

struct SetupBridgeBoundary<'a>{
 uninstall:bool,
 root:Option<&'a str>,
 report_path:std::path::PathBuf,
}

impl BridgeBoundary for SetupBridgeBoundary<'_>{
 type Listener=BridgeListener;
 type Helper=Handle;
 type Instance=Handle;

 fn open_bridge_listener(&mut self)->Result<Self::Listener>{BridgeListener::open()}
 fn spawn_uac_helper(&mut self)->Result<(Self::Helper,u32,u64)>{
  use windows_sys::Win32::System::Threading::GetProcessId;
  let request = match (self.uninstall, self.root) {
      (false, Some(root)) => InstallerRequest::SetupInstall(root),
      (true, None) => InstallerRequest::SetupUninstall,
      _ => return Err(Error::new("INSTALL_ARGS", "Invalid setup request")),
  };
  let p=spawn_elevated_installer(request,&self.report_path)?;
  let pid=unsafe{GetProcessId(p.0)};
  let stamp=identity::process_stamp(p.0)?;
  if pid==0||stamp==0{return Err(Error::new("INSTALL_IDENTITY","Cannot query elevated installer identity"));}
  Ok((p,pid,stamp))
 }
 fn poll_helper_or_bridge(&mut self,helper:&mut Self::Helper,listener:&mut Self::Listener)->Result<BridgePoll>{listener.poll(helper.0)}
 fn authenticate_and_read_bridge(&mut self,helper:&Self::Helper,listener:&mut Self::Listener,expected_pid:u32,expected_stamp:u64)->Result<BridgeRequest>{listener.authenticate_and_read(helper.0,expected_pid,expected_stamp,self.uninstall)}
 fn disconnect_rejected_bridge(&mut self,listener:&mut Self::Listener){listener.disconnect_rejected();}
 fn try_single_instance(&mut self)->Result<Option<Self::Instance>>{update_handoff::try_single_instance_nonblocking()}
 fn handoff_running_gui(&mut self,prepare:&Prepare)->Result<Self::Instance>{update_handoff::handoff_running_gui_over_pipe(prepare)}
 fn reply_bridge(&mut self,listener:&mut Self::Listener,bytes:Vec<u8>)->Result<()>{listener.reply_and_close(bytes)}
 fn finish_helper(&mut self,helper:Self::Helper)->Result<()>{finish_elevated_installer(helper,&self.report_path)}
}

pub fn setup_elevate(uninstall:bool,root:Option<&str>)->Result<BridgeOutcome<Handle>>{
 let report_path=identity::workspace()?.join(crate::installer_result::RESULT_FILE);
 let mut boundary=SetupBridgeBoundary{uninstall,root,report_path};
 Ok(run_bridge_elevation(&mut boundary,if uninstall{"uninstall"}else{"client"},None))
}

// Recovery never opens a handoff listener or asks a running GUI to stop.
pub fn setup_recover()->Result<()>{elevate_inner(InstallerRequest::SetupRecover)}
fn elevate(uninstall:bool)->Result<()>{elevate_inner(InstallerRequest::Service { uninstall })}
fn elevate_inner(request:InstallerRequest<'_>)->Result<()>{
 let report_path=identity::workspace()?.join(crate::installer_result::RESULT_FILE);
 let p=spawn_elevated_installer(request,&report_path)?;
 finish_elevated_installer(p,&report_path)
}

#[cfg(test)]mod tests {
 use super::*;
 #[test]fn relaunch_hint_matches_only_exact_installed_gui_image(){
  let root=std::path::Path::new(r"C:\Program Files\Kat Client");
  assert!(installed_gui_path(std::path::Path::new(r"c:\program files\kat client\KAT-DESKTOP.EXE"),root).is_ok());
  for image in [r"C:\Users\user\AppData\Local\Kat\kat-desktop.exe",r"C:\Program Files\Kat Client Other\kat-desktop.exe",r"C:\Program Files\Kat Client\kat-network-service.exe"] {
   let e=installed_gui_path(std::path::Path::new(image),root).unwrap_err();assert_eq!(e.code,"INSTALL_RELAUNCH_REQUIRED");assert_eq!(e.message,"服务已安装，请退出后从已安装目录启动Kat");assert!(e.path.is_none());assert!(!e.message.contains(image));
  }
 }
}
