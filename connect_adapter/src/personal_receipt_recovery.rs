//! Read-only restart routing for an existing CPU-profile personal device.
//! No credential handling, claim mutation, worker replay, allocation reset,
//! refund or automatic retry. The trusted host supplies the original
//! persisted selection and the independently verified Agent session.
use crate::{BridgeError,ConnectSession,CpuTimeOpportunity,CpuTimeClaimReceipt,ReturnState,
    node_enrollment::{EnrollmentBinding,Platform},session_transport::SessionTransport};
use aegis_node_core::{Candidate,device::store::CpuTimeDevice};

fn exact_device(device:&CpuTimeDevice,binding:&EnrollmentBinding)->bool{
    matches!(binding.platform,Platform::Android|Platform::Macos)&&
        binding.identity.node==device.node_id()&&binding.identity.agent.is_some()
}
/// Reconcile the original uncertain claim, not a replacement discovery.
/// A positive historical receipt is not permission to run a worker.
pub fn recover_personal_claim<T:SessionTransport>(session:&ConnectSession<T>,device:&CpuTimeDevice,
    original:&CpuTimeOpportunity,binding:&EnrollmentBinding)->Result<CpuTimeClaimReceipt,BridgeError>{
    let deny=||BridgeError::Envelope;
    if !exact_device(device,binding)||!device.unresolved().is_empty(){return Err(deny());}
    let hold=device.pending_claim().ok_or_else(deny)?;
    let agent=binding.identity.agent.as_deref().ok_or_else(deny)?;
    if hold.agent!=agent||hold.mission!=original.issue_id()||
        hold.policy_revision!=original.policy_revision()||hold.required.ai_tokens!=0||
        hold.required.compute_units!=original.required_cpu_us()||original.parallel(){
        return Err(deny());
    }
    session.recover_cpu_time_claim_bound(original,agent,&binding.identity.origin,&hold.key)
}
/// Only the exact durable candidate is eligible for historical recovery.
/// No fresh consent is synthesized; historical evidence is not a grant.
/// No submission or replacement candidate if the receipt is missing.
pub fn recover_personal_return<T:SessionTransport>(session:&ConnectSession<T>,device:&CpuTimeDevice,
    candidate:&Candidate,binding:&EnrollmentBinding)->Result<ReturnState,BridgeError>{
    if !exact_device(device,binding)||!device.unresolved().is_empty()||
        candidate.attempt.scope.node!=device.node_id()||
        binding.identity.agent.as_deref()!=Some(candidate.attempt.scope.agent.as_str()){
        return Err(BridgeError::Envelope);
    }
    let (exact,_)=device.candidate(&candidate.attempt.scope.lease)?.ok_or(BridgeError::Envelope)?;
    if &exact!=candidate{return Err(BridgeError::Envelope);}
    session.recover_cpu_time_persisted_bound(device,candidate,&binding.identity.origin)
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::device_authority::DeviceIdentity;
    use aegis_node_core::{Budget,device::ClaimHold,admission::{CPU_TIME_US_V1,ProfiledBudget,ProfiledResources,Resources,Observation,Availability},
        connect_transport::{ConnectReply,TransportError}};
    use std::{cell::Cell,path::PathBuf,os::unix::fs::DirBuilderExt,sync::atomic::{AtomicU64,Ordering}};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let p=std::env::temp_dir().join(format!("aegis-personal-receipts-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p)
        }
    }
    impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    struct ReceiptWire<'a>(&'a Cell<u32>);
    impl SessionTransport for ReceiptWire<'_>{
        fn claim_cpu_time_receipt_bound(&self,i:&str,k:&str,a:&str,o:&str)->Result<ConnectReply,TransportError>{
            assert_eq!((i,k,a,o),("m","original-task","agent","https://hub.example"));
            self.0.set(self.0.get()+1);
            Ok(ConnectReply{exit:0,envelope:r#"{"ok":true,"contract":1,"command":"claim-receipt","as":"agent","data":{"status":"UNKNOWN"}}"#.into()})
        }
        fn claim_cpu_time_bound(&self,_:&str,_:&str,_:&str,_:&str)->Result<ConnectReply,TransportError>{
            panic!("recovery must not claim")
        }
    }
    #[test]fn restart_uses_original_hold_and_unknown_stays_held(){
        let t=Temp::new();
        let b=|n|Budget{compute_units:n,ai_tokens:0};
        let p=|n|ProfiledBudget{profile:CPU_TIME_US_V1,budget:b(n)};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{compute:Some(Observation{
            availability:Availability::Available(100),observed_at_ms:100,expires_at_ms:200}),ai:None}};
        let mut d=CpuTimeDevice::create(&t.0,"node".into(),p(100),100,500,10).unwrap();
        d.hold_claim(ClaimHold{key:"original-task".into(),mission:"m".into(),agent:"agent".into(),
            policy_revision:1,required:b(20)},p(20),p(100),sample,sample,101).unwrap();
        drop(d);
        let d=CpuTimeDevice::open(&t.0).unwrap();
        let mut bound=EnrollmentBinding{identity:DeviceIdentity{origin:"https://hub.example".into(),owner:"owner".into(),
            agent:Some("agent".into()),node:"node".into(),key_generation:1,public_key_fingerprint:[1;32]},
            platform:Platform::Android,credential_id:"fixture".into(),public_key_b64:"fixture".into(),expires_at_ms:500};
        let good=CpuTimeOpportunity::restore_cpu_time_intent("m".into(),"p".into(),1,20,CPU_TIME_US_V1).unwrap();
        let wrong=CpuTimeOpportunity::restore_cpu_time_intent("m".into(),"p".into(),2,20,CPU_TIME_US_V1).unwrap();
        let count=Cell::new(0);
        let s=ConnectSession::with_transport(ReceiptWire(&count),"agent".into(),100).unwrap();
        assert!(recover_personal_claim(&s,&d,&wrong,&bound).is_err());
        bound.identity.node="other".into();
        assert!(recover_personal_claim(&s,&d,&good,&bound).is_err());
        bound.identity.node="node".into();
        assert_eq!(count.get(),0);
        assert_eq!(recover_personal_claim(&s,&d,&good,&bound).unwrap(),CpuTimeClaimReceipt::Unknown);
        assert_eq!(count.get(),1);
        assert_eq!(d.pending_claim().unwrap().key,"original-task");
        assert_eq!(d.remaining_cpu_us(),100);
    }
}
