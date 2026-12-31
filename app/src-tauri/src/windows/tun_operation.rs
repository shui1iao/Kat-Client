// The GUI only expresses intent. OS/data lifecycle lives in the high-core Manager.
// First attempt plus at most three subsequent one-second monitor ticks.
const BASE_ATTEMPTS: u8 = 4;
fn tun_withdrawn(status:&Value)->bool {
 status["cleanup_complete"]==true && status["cleanup_pending"]!=true && status["enabled"]==false
}

impl NetworkController {
 pub async fn tun_set(&self,enabled:bool)->Result<NetworkStatus>{let _lock=self.operation.lock().await;self.tun_attempt.fetch_add(1,Ordering::SeqCst);let result=self.tun_set_unlocked(enabled).await;if let Err(e)=&result{if e.code!="RECOVERY_PENDING"{self.tun_failure(if enabled{Phase::ExplicitEnable}else{Phase::ExplicitDisable},e,if enabled{Stage::EnablePrepare}else{Stage::Cleanup});}}result}
 async fn tun_set_unlocked(&self,enabled:bool)->Result<NetworkStatus>{
  self.ensure_core_mutation_settled().await?;
  if !enabled&&!self.desired_tun.load(Ordering::SeqCst)&&!self.tun_engaged.load(Ordering::SeqCst)&&!self.core.as_ref().is_some_and(|c|c.elevated()){
   self.clear_withdrawn_authorization();
   return self.status_unlocked().await;
  }
  if enabled && !self.before_tun_enable_unlocked().await? {return self.status_unlocked().await;}
  self.tun_fallback_ready.store(false,Ordering::SeqCst);
  // Repeating OFF during its own cleanup keeps the later proxy choice.
  if enabled||self.desired_tun.load(Ordering::SeqCst){self.proxy_declined.store(false,Ordering::SeqCst);}
  if enabled {
   self.base_recovery.lock().unwrap().take();
  } else if !self.proxy_declined.load(Ordering::SeqCst) && self.base_recovery.lock().unwrap().is_none() {
   // Capture before withdrawal (not after waiting for the core or a retry).
   // A query failure must inhibit fallback, never the requested TUN cleanup.
   let guard=super::proxy::fallback_guard();
   *self.base_recovery.lock().unwrap()=Some(BaseRecovery{guard,remaining:BASE_ATTEMPTS,error:None});
  }
  self.desired_tun.store(enabled,Ordering::SeqCst);self.tun_safety_stop.store(false,Ordering::SeqCst);
  let result=if enabled{
   let guard=self.enable_fallback_guard();
   let result=self.tun_enable_unlocked().await;
   if let Err(e)=&result {self.arm_failed_enable(e,guard);}
   result
  }else{self.tun_disable_unlocked().await};
  if enabled&&result.as_ref().is_err_and(|e|e.code=="WAITING_NETWORK"){self.tun_engaged.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;return self.status_unlocked().await;}
  if result.as_ref().is_err_and(|e|e.code=="RECOVERY_PENDING"){self.desired_tun.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;if !enabled{return self.status_unlocked().await;}return Err(result.unwrap_err());}
  if let Err(e)=&result{
   self.tun_failure(if enabled{Phase::ExplicitEnable}else{Phase::ExplicitDisable},e,Stage::EnablePrepare);
   self.tun_safety_stop.store(true,Ordering::SeqCst);*self.tun_error.lock().unwrap()=Some(e.code.clone());
   if enabled {if let Err(recovery)=self.tun_failed_base_unlocked().await.map_err(|e|crate::tun_diagnostics::failure(e,Stage::BaseRecovery)){self.tun_failure(Phase::Cleanup,&recovery,Stage::Cleanup);return Err(recovery);}}
   if !enabled {if let Err(recovery)=self.tun_cleared_base_unlocked().await{self.tun_failure(Phase::Cleanup,&recovery,Stage::BaseRecovery);}}
  }else{*self.tun_error.lock().unwrap()=None;if !enabled{self.settle_base_proxy_unlocked().await?;}}
  result?;self.status_unlocked().await
 }
 // Called under operation, BEFORE publishing the next intent. An accepted OFF
 // is not a completed withdrawal. In particular, network_clear alone does not
 // release the old journal. Only retry retained failures, never race its worker.
 // Ok(false) is an idempotent request for a confirmed active tunnel.
 async fn before_tun_enable_unlocked(&self)->Result<bool>{
  let core=self.core.as_ref().ok_or_else(||Error::new("CORE_NOT_READY","Core unavailable"))?;
  let owned=self.tun_engaged.load(Ordering::SeqCst);
  if core.elevated(){
   let s=core.request("network.tun.status",json!({}),Duration::from_secs(5)).await?;
   if owned && self.desired_tun.load(Ordering::SeqCst) && !self.tun_safety_stop.load(Ordering::SeqCst)
      && s["enabled"]==true && s["cleanup_pending"]!=true {return Ok(false);}
   if !tun_withdrawn(&s) {
    if s["state"]!="error" {return Err(Error::new("RECOVERY_PENDING","上一次 TUN 清理尚未完成，请稍后再开启"));}
    self.tun_disable_unlocked().await?;
   }
  }else if owned{
   self.tun_disable_unlocked().await?;
  }
  // Cleanup finished between OFF and the monitor's next tick. Complete the
  // same proxy fallback (including its persisted preference) exactly once.
  if owned && !self.desired_tun.load(Ordering::SeqCst){
   self.tun_engaged.store(false,Ordering::SeqCst);
   *self.tun_error.lock().unwrap()=None;
   self.settle_base_proxy_unlocked().await?;
  }
  Ok(true)
 }
 // A failed activation gets one guarded attempt, never a fresh baseline
 // after UAC or a second chance at a refused watchdog handover.
 fn arm_failed_enable(&self,e:&Error,guard:Result<super::proxy::FallbackGuard>){
  match e.code.as_str(){
   "WAITING_NETWORK"|"RECOVERY_PENDING"=>{},
   "HANDOVER_PROXY_RECOVERY_PENDING"=>self.cancel_base_recovery(),
   _=>self.arm_failure_guard(guard),
  }
 }
 fn arm_failure_guard(&self,guard:Result<super::proxy::FallbackGuard>){
  // A failed handoff must never turn a TUN-only session into a new proxy takeover.
  if !self.proxy_declined.load(Ordering::SeqCst)&&!self.restoring_tun_only_update(){
   self.base_recovery.lock().unwrap().get_or_insert(BaseRecovery{guard,remaining:1,error:None});
  }
 }
 async fn tun_failed_base_unlocked(&self)->Result<()>{
  if let Err(primary)=self.failed_tun_cleanup_unlocked().await{
   if let Err(recovery)=self.tun_cleared_base_unlocked().await{self.tun_failure(Phase::Cleanup,&recovery,Stage::BaseRecovery);}
   return Err(primary)
  }
  self.settle_base_proxy_unlocked().await
 }
 async fn tun_cleared_base_unlocked(&self)->Result<()>{
  let core=self.core.as_ref().ok_or_else(||Error::new("CORE_NOT_READY","Core unavailable"))?;
  let s=core.request("network.tun.status",json!({}),Duration::from_secs(5)).await?;
  if !crate::lifecycle::tun_network_cleared(&s){return Err(Error::new("RECOVERY_PENDING","Native TUN resource withdrawal is not confirmed"))}
  let e=core.request("network.egress.get",Value::Null,Duration::from_secs(5)).await?;
  if e["enabled"]!=false{return Err(Error::new("RECOVERY_PENDING","Ordinary egress remains fenced"))}
  // OS interception is gone; this flag is not permission to Begin or complete
  // the journal. Native Manager and original service retain both those gates.
  self.tun_engaged.store(false,Ordering::SeqCst);
  self.settle_base_proxy_unlocked().await
 }
 // The delayed half of an accepted OFF. A later explicit choice wins over it,
 // however often cleanup is retried, until the next session starts.
 async fn settle_base_proxy_unlocked(&self)->Result<()>{
  if self.proxy_declined.load(Ordering::SeqCst){return Ok(())}
  let guard={
   let mut pending=self.base_recovery.lock().unwrap();
   if let Some(task)=pending.as_mut() {
    if task.remaining==0 {return Err(Error::new(task.error.as_deref().unwrap_or("RECOVERY_PENDING"),"基础代理未恢复，请手动开启"))}
    task.remaining-=1;
    task.guard.clone()
   }else{return Ok(())} // superseded withdrawal, including by a successful ON
  };
  let result=match guard {
   Err(e)=>Err(e),
   Ok(g)=>self.restore_base_proxy_unlocked(&g).await,
  };
  let mut pending=self.base_recovery.lock().unwrap();
  if let Err(e)=&result {
   if let Some(task)=pending.as_mut(){
    task.error=Some(e.code.clone());
    // Only transient pre-write failures. Never retry an ownership conflict,
    // an unconfirmed write, or a preference save.
    if !self.fallback_allowed() || !matches!(e.code.as_str(),"CORE_MUTATION_UNCERTAIN"|"CORE_TIMEOUT"|"CORE_NOT_READY"|"CORE_BUSY") {
     task.remaining=0;
    }
    if task.remaining==0 {task.guard=Err(e.clone());} // release the WinINet snapshot
   }
  }else{pending.take();}
  result
 }
 async fn restore_base_proxy_unlocked(&self,guard:&super::proxy::FallbackGuard)->Result<()>{
  self.ensure_fallback_allowed()?;
  self.ensure_core_mutation_settled().await?;
  self.ensure_fallback_allowed()?;
  let core=self.core.as_ref().ok_or_else(||Error::new("CORE_NOT_READY","Core unavailable"))?;
  let s=core.request("status",Value::Null,Duration::from_secs(5)).await?;
  self.ensure_fallback_allowed()?;
  match s.pointer("/runtime/state").and_then(Value::as_str){
   Some("running")=>{},Some("stopped")=>{
    core.request("core.start",Value::Null,Duration::from_secs(15)).await?;
    self.ensure_fallback_allowed()?;
   },
   _=>return Err(Error::new("CORE_NOT_READY","Base runtime recovery is unconfirmed"))
  }
  for kind in ["http","socks"] {
   self.endpoint(kind).await?;
   self.ensure_fallback_allowed()?;
  }
  let n=self.proxy_set_unlocked(true,Some(guard),true).await?;
  self.ensure_fallback_allowed()?;
  if !n.system_proxy.enabled||n.tun.enabled||self.tun_engaged.load(Ordering::SeqCst){return Err(Error::new("RECOVERY_PENDING","Base proxy recovery is incomplete"))}
  let store=crate::user_store::Store::new(super::identity::workspace()?)?;
  let _intent=self.settings_lock.lock().unwrap();
  self.ensure_fallback_allowed()?;
  crate::preferences::set_intent(&store,Some(true),None)?; // preserve user tun intent instead of Some(true),Some(false)
  self.desired_tun.store(false,Ordering::SeqCst);self.tun_safety_stop.store(true,Ordering::SeqCst);
  self.tun_fallback_ready.store(true,Ordering::SeqCst);Ok(())
 }
 async fn failed_tun_cleanup_unlocked(&self)->Result<()>{
  self.desired_tun.store(false,Ordering::SeqCst);self.tun_safety_stop.store(true,Ordering::SeqCst);
  tokio::time::timeout(Duration::from_secs(55),async{loop{
   match self.tun_disable_unlocked().await{Ok(())=>return Ok(()),Err(e)if e.code=="RECOVERY_PENDING"||e.tun.as_ref().and_then(|d|d.code.as_deref())==Some("ADAPTER_REMAINS")=>{tokio::time::sleep(Duration::from_millis(100)).await;},Err(e)=>return Err(e)}
  }}).await.map_err(|_|Error::new("RECOVERY_PENDING","Owned TUN cleanup did not finish in its operation budget"))?
 }
 pub async fn recover_failed_core(&self)->Result<()>{
  let _lock=self.operation.lock().await;
  let core=self.core.as_ref().ok_or_else(||Error::new("CORE_NOT_READY","Core unavailable"))?;
  if !matches!(*core.life().borrow(),crate::supervisor::Life::Exited(_)){return Ok(())}
  if core.snapshot().update_pending(){return Err(Error::new("CORE_UPDATE_IN_PROGRESS","Update retains shutdown ownership"));}
  // Retain the pending OFF's budget, cancellation and terminal errors. Only
  // rebase its snapshot through a verified journal rollback, never replace
  // an older guard with whatever happens to be live at crash time.
  let previous=self.base_recovery.lock().unwrap().as_ref().map(|task|task.guard.clone());
  let guard=previous.transpose().and_then(|prior|super::proxy::restored_guard(prior.as_ref()));
  if let Some(task)=self.base_recovery.lock().unwrap().as_mut(){task.guard=guard.clone();}
  self.restore_proxy_unlocked()?;
  // restart_process proves exact old HANDLE exit before spawning an ordinary,
  // non-running replacement; no elevation or TUN attempt occurs here.
  core.restart_process(Duration::from_secs(5)).await?;
  self.failed_tun_cleanup_unlocked().await?;
  self.drain_previous_watchdog().await?;
  self.arm_failure_guard(guard);
  self.tun_failed_base_unlocked().await
 }
 pub fn has_owned_tun_session(&self)->bool{self.desired_tun.load(Ordering::SeqCst)||self.tun_engaged.load(Ordering::SeqCst)||self.core.as_ref().is_some_and(|c|c.elevated())}
 async fn monitor_once(&self,phase:&(impl Fn(bool)+Sync))->Option<Error>{
  let _lock=self.operation.lock().await;
  if !self.fallback_allowed(){return None;}
  // Publish under operation, *after* any retry or fallback has settled. In
  // particular an accepted OFF may finish without another WebView status read.
  let was_ready=self.tun_fallback_ready.load(Ordering::SeqCst);
  let failure=self.monitor_unlocked(phase).await;
  // Hidden startup has no WebView polling status. Observe outside the menu
  // lock, on the existing worker, before publishing this tick's revision.
  if self.proxy_snapshot().is_some(){
   if let Ok(enabled)=super::proxy::poll_enabled(){
    self.remember_proxy(&if enabled{SwitchStatus::on()}else{SwitchStatus::off()});
   }
  }
  phase(!was_ready && self.tun_fallback_ready.load(Ordering::SeqCst));
  failure
 }
 async fn monitor_unlocked(&self,phase:&(impl Fn(bool)+Sync))->Option<Error>{
  if !self.desired_tun.load(Ordering::SeqCst)&&self.tun_engaged.load(Ordering::SeqCst){
   let Some(core)=&self.core else{return None};
   if core.elevated(){match core.request("network.tun.status",json!({}),Duration::from_secs(5)).await {
    Ok(s) if tun_withdrawn(&s)=>{
     self.tun_engaged.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;
     self.remember_tun(&SwitchStatus::off());
     if let Err(e)=self.settle_base_proxy_unlocked().await {
      if self.base_error().is_none(){self.remember_tun(&SwitchStatus::error(&e.code));}
      self.tun_failure(Phase::Cleanup,&e,Stage::BaseRecovery);return Some(e);
     }
    },
    Ok(s) if s["state"]=="error"=>{
     self.remember_tun(&reported_tun(&s));
     if self.tun_error.lock().unwrap().is_none(){
      *self.tun_error.lock().unwrap()=Some("TUN_OPERATION_FAILED".into());
      let mut e=Error::new("TUN_OPERATION_FAILED","Owned cleanup has a retained error");
      if let Some(d)=s.get("failure").and_then(|d|serde_json::from_value::<Detail>(d.clone()).ok()){e=e.tun(d);}
      self.tun_failure(Phase::Cleanup,&e,Stage::Cleanup);return Some(e);
     }
    },
    _=>{} // Until withdrawal or a retained error is confirmed, cleanup stays fenced.
   }}
   return None;
  }
  if !self.desired_tun.load(Ordering::SeqCst){
   let retry=self.base_recovery.lock().unwrap().as_ref().is_some_and(|t|t.error.is_some() && t.remaining>0);
   if retry && self.fallback_allowed(){
    if let Err(e)=self.settle_base_proxy_unlocked().await {
     self.tun_failure(Phase::Cleanup,&e,Stage::BaseRecovery);
     if self.base_recovery.lock().unwrap().as_ref().is_some_and(|t|t.remaining==0){return Some(e);}
    }
   }
   return None;
  }
  if self.tun_safety_stop.load(Ordering::SeqCst){return None;}
  let Some(core)=&self.core else{return None};if !core.elevated(){return None}
  // Read only: no GUI physical refresh/Pause/Replace, no second active writer.
  match core.request("network.tun.status",json!({}),Duration::from_secs(5)).await{
   Ok(s)=>{
    let mut observed=reported_tun(&s);
    observed.intent=true;
    self.remember_tun(&observed);
    self.tun_engaged.store(s["cleanup_complete"]!=true,Ordering::SeqCst);
    if s["state"]=="waiting_network"&&tun_withdrawn(&s){
     phase(false);
     let guard=self.enable_fallback_guard();
     match self.tun_enable_unlocked().await{
      Ok(())=>{*self.tun_error.lock().unwrap()=None;return None;},
      Err(e)if e.code=="WAITING_NETWORK"=>{self.tun_engaged.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;self.remember_tun(&observed);return None;},
      Err(e)if e.code=="RECOVERY_PENDING"=>{self.desired_tun.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;return Some(e);},
      Err(e)=>{
       self.arm_failed_enable(&e,guard);
       self.tun_safety_stop.store(true,Ordering::SeqCst);*self.tun_error.lock().unwrap()=Some(e.code.clone());
       self.tun_failure(Phase::Observation,&e,Stage::EnablePrepare);
       if let Err(recovery)=self.tun_failed_base_unlocked().await.map_err(|r|crate::tun_diagnostics::failure(r,Stage::BaseRecovery)){self.tun_failure(Phase::Cleanup,&recovery,Stage::BaseRecovery);return Some(recovery);}
       return Some(e);
      }
     }
    }
    if s["state"]=="error"{
     phase(false);
     self.tun_safety_stop.store(true,Ordering::SeqCst);*self.tun_error.lock().unwrap()=Some("TUN_OPERATION_FAILED".into());
     let mut failure=Error::new("TUN_OPERATION_FAILED","Owned TUN failed");
     if let Some(d)=s.get("failure").and_then(|d|serde_json::from_value::<Detail>(d.clone()).ok()){failure=failure.tun(d);}
     self.tun_failure(Phase::Observation,&failure,Stage::ActiveFailure);
     self.arm_failure_guard(super::proxy::fallback_guard());
     if let Err(e)=self.tun_failed_base_unlocked().await{self.tun_failure(Phase::Cleanup,&e,Stage::BaseRecovery);return Some(e);}
     return Some(failure);
    }
   },
   Err(e)=>{
    // Do not extend a previous ON past a failed read. This is presentation
    // only: a transient pipe failure must not issue a competing recovery.
    self.remember_tun(&SwitchStatus{intent:true,state:"recovering".into(),..SwitchStatus::off()});
    if matches!(*core.life().borrow(),crate::supervisor::Life::Exited(_)){self.tun_safety_stop.store(true,Ordering::SeqCst);*self.tun_error.lock().unwrap()=Some(e.code);}
   }
  }
  None
 }
 pub(super) async fn tun_poll_cleanup_pending(&self)->Result<bool>{
  let _lock=self.operation.lock().await;
  self.desired_tun.store(false,Ordering::SeqCst);
  if let Some(core)=&self.core{if core.elevated()&&!matches!(*core.life().borrow(),crate::supervisor::Life::Exited(_)){
   let s=core.request("network.tun.status",json!({}),Duration::from_secs(5)).await?;
   if s["state"]=="error"{
    let mut failure=Error::new("TUN_OPERATION_FAILED","Owned cleanup has a retained error");
    if let Some(d)=s.get("failure").and_then(|d|serde_json::from_value::<Detail>(d.clone()).ok()){failure=failure.tun(d);}
    *self.tun_error.lock().unwrap()=Some(failure.code.clone());
    self.tun_failure(Phase::Cleanup,&failure,Stage::Cleanup);
    return Err(failure);
   }
   if s["cleanup_complete"]==true{
    self.restore_proxy_unlocked()?;
    self.tun_engaged.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;
    return Ok(false);
   }
   if s["cleanup_pending"]==true{return Ok(true);}
   return Err(Error::new("RECOVERY_PENDING","Core TUN cleanup is incomplete"));
  }}
  if self.tun_engaged.load(Ordering::SeqCst){
   let state=call(ServiceRequest::Status).await?;
   if state.pointer("/core_tun_recovery/cleanup_complete")==Some(&Value::Bool(true)){
    self.restore_proxy_unlocked()?;
    self.tun_engaged.store(false,Ordering::SeqCst);*self.tun_error.lock().unwrap()=None;
    return Ok(false);
   }
   let legacy_pending=state.pointer("/core_tun_recovery/conflicts").and_then(Value::as_u64)==Some(0)
    && state.pointer("/core_tun_recovery/pending").and_then(Value::as_u64).is_some_and(|p|p>0);
   if state.pointer("/core_tun_recovery/cleanup_pending")==Some(&Value::Bool(true)) || legacy_pending {
    return Ok(true);
   }
   return Err(Error::new("RECOVERY_PENDING","网络服务尚未完成内核 TUN 退出恢复"));
  }
  self.restore_proxy_unlocked()?;
  Ok(false)
 }
}
