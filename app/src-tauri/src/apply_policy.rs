use crate::error::Result;
use serde::{Deserialize, Serialize};
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]pub struct Ports{pub http:u16,pub socks:u16}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]pub struct Restore{pub system_proxy:bool,pub tun:bool}
/// Both endpoints come exclusively from successful Go document.validate projections.
pub fn assess(previous:&crate::document::ValidatedDocument,next:&crate::document::ValidatedDocument,runtime:Option<Ports>,running:bool)->Result<Restore>{
 let old=previous.ports();let new=next.ports();
 Ok(Restore{system_proxy:old.http!=new.http||(running&&runtime.is_none_or(|r|r.http!=old.http)),tun:old.socks!=new.socks||(running&&runtime.is_none_or(|r|r.socks!=old.socks))})
}

pub fn update_http_port_from_status(s:&serde_json::Value)->std::result::Result<Option<u16>,()>{
 match s.pointer("/runtime/state").and_then(serde_json::Value::as_str){
  Some("stopped")=>Ok(None),
  Some("running")=>{
   if !s.pointer("/local/http/host").and_then(serde_json::Value::as_str).is_some_and(crate::is_allowed_local_host)
    || s.pointer("/local/http/ready")!=Some(&serde_json::Value::Bool(true)){return Err(());}
   let port=s.pointer("/local/http/port").and_then(serde_json::Value::as_u64).and_then(|n|u16::try_from(n).ok()).filter(|p|*p!=0).ok_or(())?;
   Ok(Some(port))
  }
  _=>Err(()),
 }
}

pub fn local_entry_ready(host:&str,port:u16,ready:bool)->bool{
 crate::is_allowed_local_host(host)&&port!=0&&ready
}

pub fn runtime_ports_from_status(s:&serde_json::Value)->Option<Ports>{
 for kind in ["http","socks"]{
  if !s.pointer(&format!("/local/{kind}/host")).and_then(serde_json::Value::as_str).is_some_and(crate::is_allowed_local_host)
   || s.pointer(&format!("/local/{kind}/ready"))!=Some(&serde_json::Value::Bool(true)){return None;}
 }
 Some(Ports{
  http:u16::try_from(s.pointer("/local/http/port")?.as_u64()?).ok()?,
  socks:u16::try_from(s.pointer("/local/socks/port")?.as_u64()?).ok()?,
 })
}
#[cfg(test)]mod tests{
 use super::*;use serde_json::json;use crate::document::{DocumentFormat,ValidatedDocument};
 fn doc(format:DocumentFormat,http:u16,socks:u16)->ValidatedDocument{ValidatedDocument::from_reply("not host-parsed",format,&json!({"valid":true,"format":format,"ports":{"http":http,"socks":socks},"counts":{"nodes":0,"groups":0,"rules":0,"providers":0}})).unwrap()}
 #[test]fn active_switches_preserved_for_edits_and_all_format_conversions(){for from in [DocumentFormat::Json,DocumentFormat::Yaml,DocumentFormat::Yml]{for to in [DocumentFormat::Json,DocumentFormat::Yaml,DocumentFormat::Yml]{assert_eq!(assess(&doc(from,7890,7891),&doc(to,7890,7891),Some(Ports{http:7890,socks:7891}),true).unwrap(),Restore{system_proxy:false,tun:false});}}}
 #[test]fn only_changed_entry_restored(){let old=doc(DocumentFormat::Json,7890,7891);assert_eq!(assess(&old,&doc(DocumentFormat::Yaml,7892,7891),Some(old.ports()),true).unwrap(),Restore{system_proxy:true,tun:false});assert_eq!(assess(&old,&doc(DocumentFormat::Yml,7890,7893),Some(old.ports()),true).unwrap(),Restore{system_proxy:false,tun:true});}
 #[test]fn unknown_or_mismatched_runtime_never_leaves_stale_redirect(){let old=doc(DocumentFormat::Yaml,7890,7891);for runtime in [None,Some(Ports{http:7880,socks:7881})]{assert_eq!(assess(&old,&old,runtime,true).unwrap(),Restore{system_proxy:true,tun:true});}assert_eq!(assess(&old,&old,None,false).unwrap(),Restore{system_proxy:false,tun:false});}
 #[test]fn allow_lan_local_host_validation_accepts_loopback_and_unspecified_and_rejects_external(){
  for host in ["127.0.0.1","0.0.0.0"]{
   assert!(crate::is_allowed_local_host(host));
   assert!(local_entry_ready(host,7890,true));
   assert!(!local_entry_ready(host,0,true));
   assert!(!local_entry_ready(host,7890,false));
   let status=json!({"runtime":{"state":"running"},"local":{"http":{"host":host,"port":7890,"ready":true},"socks":{"host":host,"port":7891,"ready":true}}});
   assert_eq!(update_http_port_from_status(&status),Ok(Some(7890)));
   assert_eq!(runtime_ports_from_status(&status),Some(Ports{http:7890,socks:7891}));
  }
  for bad in ["192.168.1.5","10.0.0.2","localhost","::",""]{
   assert!(!crate::is_allowed_local_host(bad));
   assert!(!local_entry_ready(bad,7890,true));
   let status=json!({"runtime":{"state":"running"},"local":{"http":{"host":bad,"port":7890,"ready":true},"socks":{"host":bad,"port":7891,"ready":true}}});
   assert_eq!(update_http_port_from_status(&status),Err(()));
   assert_eq!(runtime_ports_from_status(&status),None);
  }
  let stopped=json!({"runtime":{"state":"stopped"}});
  assert_eq!(update_http_port_from_status(&stopped),Ok(None));
 }
}
