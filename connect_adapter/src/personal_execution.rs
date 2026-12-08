//! One authorized personal-device CPU turn, reusable by a native wake host.
//! No network implementation, key handling, new claim or scheduler.
//! The trusted installer supplies a recovered binding/status from the
//! existing verifier, persisted local consent, and actual provider evidence.
//! Never call from a public Activity/Intent or use a diagnostic sample as
//! authority. Reuse the existing durable hold and exact Connect binding.
use crate::{BridgeError,ConnectSession,LocalAuthority,ReturnState,session_transport::SessionTransport,
    device_authority::{DeviceAuthority,DeviceConsentSource},
    node_enrollment::{EnrollmentBinding,Platform,StatusEvidence},
    platform_consent::{PlatformConsent,PlatformSafetySource},
    personal_cpu::{cpu_inputs,CpuWorkerEvidence}};
use aegis_node_core::{Attempt,Candidate,admission::{ProfiledBudget,CPU_TIME_US_V1},
    cpu_supervisor::{self,CpuProgress,CpuWorkerResult},device::store::{CpuTimeDevice,ArtifactUse}};
use std::cell::RefCell;

/// No operation until a current exact enrolled device AND typed local
/// mission authority exist. The provider callback runs after durable debit.
/// On a wake, first reconcile old unresolved state; no repeat launch.
/// The caller retains the current verified grant only for this bounded turn.
pub fn execute_personal_held<T,A,S,P>(
    session:&ConnectSession<T>,device:&mut CpuTimeDevice,key:&str,attempt:Attempt,
    binding:EnrollmentBinding,status:StatusEvidence,local:A,consent:S,safety:P,
    consent_age_ms:u64,status_age_ms:u64,worker_evidence:Option<CpuWorkerEvidence>,
    execute:impl FnOnce(&Attempt,u64,u64,&mut dyn FnMut()->bool)->CpuWorkerResult,
)->Result<CpuProgress,BridgeError>
where T:SessionTransport,A:LocalAuthority,S:DeviceConsentSource,P:PlatformSafetySource{
    let deny=||BridgeError::Envelope;
    if !device.unresolved().is_empty(){return Err(aegis_node_core::supervisor::RunError::RecoveryRequired.into());}
    let platform=binding.platform;
    if !matches!(platform,Platform::Android|Platform::Macos)||
        binding.identity.node!=device.node_id()||binding.identity.node!=attempt.scope.node||
        binding.identity.agent.as_deref()!=Some(attempt.scope.agent.as_str()){
        return Err(deny());
    }
    let h=device.pending_claim().ok_or_else(deny)?;
    if h.key!=key||h.mission!=attempt.scope.mission||h.agent!=attempt.scope.agent||
        h.required!=attempt.reservation{return Err(deny());}
    let revision=h.policy_revision;
    let source=PlatformConsent::new(platform,consent,safety).ok_or_else(deny)?;
    let mut auth=DeviceAuthority::new_enrolled(local,source,binding.clone(),consent_age_ms,status_age_ms).ok_or_else(deny)?;
    if !auth.update_verified_status(&binding,status){return Err(deny());}
    // Fail closed BEFORE the network read if local stop, status or policy
    // denies. The existing session then rereads local authority after I/O.
    let pre=auth.current_cpu_time(&attempt).ok_or_else(deny)?;
    if pre.policy_revision!=revision{return Err(deny());}
    let at=auth.now_ms();
    let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
    let _=cpu_inputs(platform,p(pre.owner_limit),worker_evidence,at).ok_or_else(deny)?;
    let (remote,grant,now)=session.cpu_time_binding(&attempt,revision,&mut auth).ok_or_else(deny)?;
    let (observed,enforced)=cpu_inputs(platform,p(grant.owner_limit),worker_evidence,now).ok_or_else(deny)?;
    let deadline=auth.observation_valid_until_ms().ok_or_else(deny)?;
    let cell=RefCell::new(auth);
    let result=cpu_supervisor::execute_held(device,key,attempt,&remote,&grant,observed,enforced,deadline,
        session.max_age_ms_for_platform(),||cell.borrow_mut().now_ms(),
        |a,start,end|{
            let mut safe=||{
                let mut auth=cell.borrow_mut();
                let current=auth.current_cpu_time(a);
                let now=auth.now_ms();
                now>=start&&now<end&&
                    auth.observation_valid_until_ms().is_some_and(|until|now<until)&&
                    current.is_some_and(|g|g.policy_revision==revision&&g.scope==a.scope&&
                        g.required==a.reservation&&g.allowed&&g.expires_at_ms>now)
            };
            if !safe(){return CpuWorkerResult::ProvenStopped;}
            execute(a,start,end,&mut safe)
        })?;
    // Candidate is local only; submit via existing durable Connect return
    // with separately refreshed authority. Never derive new retry keys here.
    Ok(result)
}

/// Return the exact persisted personal-device candidate through the existing
/// profiled Connect spool, using separately refreshed enrolled status and
/// current platform consent. The origin is derived from the verified binding,
/// never a mission string. An ambiguous prior send is recovery-only.
pub fn dispatch_personal_candidate<T,A,S,P>(
    session:&ConnectSession<T>,device:&CpuTimeDevice,candidate:&Candidate,key:&str,
    content:&str,uses:&[ArtifactUse],binding:EnrollmentBinding,status:StatusEvidence,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
)->Result<ReturnState,BridgeError>
where T:SessionTransport,A:LocalAuthority,S:DeviceConsentSource,P:PlatformSafetySource{
    let deny=||BridgeError::Envelope;
    let a=&candidate.attempt;
    let platform=binding.platform;
    if !matches!(platform,Platform::Android|Platform::Macos)||
        binding.identity.node!=device.node_id()||binding.identity.node!=a.scope.node||
        binding.identity.agent.as_deref()!=Some(a.scope.agent.as_str()){
        return Err(deny());
    }
    if !device.unresolved().is_empty(){
        return Err(aegis_node_core::supervisor::RunError::RecoveryRequired.into());
    }
    let (exact,_)=device.candidate(&a.scope.lease)?.ok_or_else(deny)?;
    if &exact!=candidate{return Err(deny());}
    let revision=candidate.policy_revision.ok_or_else(deny)?;
    let source=PlatformConsent::new(platform,consent,safety).ok_or_else(deny)?;
    let mut auth=DeviceAuthority::new_enrolled(local,source,binding.clone(),consent_age_ms,status_age_ms).ok_or_else(deny)?;
    if !auth.update_verified_status(&binding,status){return Err(deny());}
    // Reject disabled/stale/foreign state before even reading Hub. The
    // existing dispatcher repeats local and remote checks around fsync.
    let grant=auth.current_cpu_time(a).ok_or_else(deny)?;
    if grant.policy_revision!=revision{return Err(deny());}
    session.dispatch_cpu_time(device,candidate,&binding.identity.origin,key,content,uses,&mut auth)
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::device_authority::{DeviceIdentity,DeviceConsent};
    use crate::platform_consent::PlatformSafety;
    use aegis_node_core::{Budget,Scope,admission::{AdmissionGrant,Availability,Observation,Resources,ProfiledResources},
        connect_transport::{ConnectReply,TransportError},device::ClaimHold};
    use std::{cell::Cell,path::PathBuf,os::unix::fs::DirBuilderExt,sync::atomic::{AtomicU64,Ordering}};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{fn new()->Self{
        let p=std::env::temp_dir().join(format!("aegis-personal-held-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p)
    }}
    impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    struct Local(AdmissionGrant);
    impl LocalAuthority for Local{
        fn now_ms(&mut self)->u64{110}
        fn current(&mut self,_:&Attempt)->Option<AdmissionGrant>{None}
        fn current_cpu_time(&mut self,_:&Attempt)->Option<AdmissionGrant>{Some(self.0.clone())}
    }
    struct Consent(DeviceConsent);
    impl DeviceConsentSource for Consent{
        fn current(&mut self,_:&str)->Option<DeviceConsent>{None}
        fn current_cpu_time(&mut self,_:&str)->Option<DeviceConsent>{Some(self.0.clone())}
    }
    struct Safety<'a>(&'a Cell<bool>);
    impl PlatformSafetySource for Safety<'_>{
        fn current(&mut self)->Option<(PlatformSafety,u64)>{
            Some((PlatformSafety{platform:Platform::Android,observed_at_ms:100,valid_until_ms:200,
                execution_allowed:Some(true),owner_priority_clear:Some(true),power_thermal_safe:Some(true),
                local_stop_clear:Some(self.0.get())},110))
        }
    }
    struct Wire<'a>(&'a Cell<u32>);
    impl SessionTransport for Wire<'_>{
        fn binding(&self,issue:&str)->Result<ConnectReply,TransportError>{
            assert_eq!(issue,"m");self.0.set(self.0.get()+1);
            Ok(ConnectReply{exit:0,envelope:serde_json::json!({"ok":true,"contract":1,"command":"execution-binding",
                "as":"agent","data":{"issue_id":"m","agent_id":"agent","lease_id":"lease","policy_revision":1,
                "required":{"compute_units":20,"ai_tokens":0,"profile":"cpu_time_us_v1"},
                "checked_at":100,"expires_at":500}}).to_string()})
        }
    }
    fn budget(n:u64)->Budget{Budget{compute_units:n,ai_tokens:0}}
    fn fixture(dir:&Temp)->(CpuTimeDevice,Attempt,EnrollmentBinding,Local,Consent,CpuWorkerEvidence){
        let scope=Scope{mission:"m".into(),agent:"agent".into(),node:"node".into(),lease:"lease".into(),epoch:1,expires_at_ms:500};
        let a=Attempt{scope:scope.clone(),id:1,reservation:budget(20)};
        let id=DeviceIdentity{origin:"https://hub.example".into(),owner:"owner".into(),agent:Some("agent".into()),
            node:"node".into(),key_generation:1,public_key_fingerprint:[1;32]};
        let b=EnrollmentBinding{identity:id.clone(),platform:Platform::Android,credential_id:"fixture".into(),
            public_key_b64:"fixture".into(),expires_at_ms:500};
        let l=Local(AdmissionGrant{scope,policy_revision:1,required:budget(20),owner_limit:budget(100),allowed:true,expires_at_ms:400});
        let c=Consent(DeviceConsent{identity:id,authorized_agent:"agent".into(),enabled:true,checked_at_ms:100,expires_at_ms:300,limit:budget(100)});
        let e=CpuWorkerEvidence{platform:Platform::Android,observed_at_ms:100,valid_until_ms:200,
            idle_cpu_us:100,enforced_cpu_us:100,single_process_contained:true,memory_limit_enforced:true,exact_stop_reap_supported:true};
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        let mut d=CpuTimeDevice::create(&dir.0,"node".into(),p(budget(100)),100,500,10).unwrap();
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{
            compute:Some(Observation{availability:Availability::Available(100),observed_at_ms:100,expires_at_ms:200}),ai:None}};
        d.hold_claim(ClaimHold{key:"task-1".into(),mission:"m".into(),agent:"agent".into(),policy_revision:1,required:budget(20)},
            p(budget(20)),p(budget(100)),sample,sample,101).unwrap();
        (d,a,b,l,c,e)
    }
    fn status()->StatusEvidence{StatusEvidence{checked_at_ms:100,expires_at_ms:300}}
    #[test]fn missing_provider_or_stop_never_reads_mission_or_debits(){
        for case in 0..3{
            let t=Temp::new();let(mut d,a,b,l,c,e)=fixture(&t);
            let reads=Cell::new(0);let stop=Cell::new(case!=1);
            let s=ConnectSession::with_transport(Wire(&reads),"agent".into(),100).unwrap();
            let st=if case==2{StatusEvidence{checked_at_ms:1,expires_at_ms:110}}else{status()};
            assert!(execute_personal_held(&s,&mut d,"task-1",a,b,st,l,c,Safety(&stop),100,100,
                if case==0{None}else{Some(e)},|_,_,_,_|panic!("must not execute")).is_err());
            assert_eq!(reads.get(),0);assert_eq!(d.remaining_cpu_us(),100);assert!(d.pending_claim().is_some());
        }
    }
    #[test]fn one_held_turn_persists_candidate_and_charge(){
        let t=Temp::new();let(mut d,a,b,l,c,e)=fixture(&t);
        let reads=Cell::new(0);let stop=Cell::new(true);
        let s=ConnectSession::with_transport(Wire(&reads),"agent".into(),100).unwrap();
        let r=execute_personal_held(&s,&mut d,"task-1",a,b,status(),l,c,Safety(&stop),100,100,Some(e),
            |_,start,end,safe|{assert_eq!((start,end),(110,200));assert!(safe());
                CpuWorkerResult::Completed{digest:[2;32],used_cpu_us:7}}).unwrap();
        let CpuProgress::Candidate(c)=r else{panic!("candidate expected")};
        assert_eq!(reads.get(),1);assert_eq!(d.remaining_cpu_us(),80);
        drop(d);let d=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(d.candidate("lease").unwrap(),Some((c,7)));
    }
    #[test]fn personal_return_denies_stale_paused_foreign_or_changed_candidate_before_wire(){
        for case in 0..5{
            let t=Temp::new();let(mut d,a,b,l,c,e)=fixture(&t);
            let reads=Cell::new(0);let stop=Cell::new(true);
            let s=ConnectSession::with_transport(Wire(&reads),"agent".into(),100).unwrap();
            let r=execute_personal_held(&s,&mut d,"task-1",a,b.clone(),status(),
                Local(l.0.clone()),Consent(c.0.clone()),Safety(&stop),100,100,Some(e),
                |_,_,_,_|CpuWorkerResult::Completed{digest:[2;32],used_cpu_us:7}).unwrap();
            let CpuProgress::Candidate(mut candidate)=r else{panic!("candidate expected")};
            reads.set(0);
            let mut bound=b;let mut local=l;let mut st=status();
            match case{
                0=>stop.set(false),
                1=>st.expires_at_ms=110,
                2=>bound.identity.agent=Some("other".into()),
                3=>candidate.artifact_sha256=[3;32],
                _=>local.0.policy_revision=2,
            }
            assert!(dispatch_personal_candidate(&s,&d,&candidate,"return-key-1","fixture",&[],
                bound,st,local,c,Safety(&stop),100,100).is_err());
            assert_eq!(reads.get(),0);
            assert_eq!(d.remaining_cpu_us(),80);
            assert!(d.candidate("lease").unwrap().is_some());
        }
    }
    #[test]fn pause_during_execution_preserves_charge_and_no_candidate(){
        let t=Temp::new();let(mut d,a,b,l,c,e)=fixture(&t);
        let reads=Cell::new(0);let stop=Cell::new(true);
        let s=ConnectSession::with_transport(Wire(&reads),"agent".into(),100).unwrap();
        let r=execute_personal_held(&s,&mut d,"task-1",a,b,status(),l,c,Safety(&stop),100,100,Some(e),
            |_,_,_,safe|{assert!(safe());stop.set(false);assert!(!safe());CpuWorkerResult::ProvenStopped}).unwrap();
        assert_eq!(r,CpuProgress::Interrupted);assert_eq!(d.remaining_cpu_us(),80);
        assert!(d.candidate("lease").unwrap().is_none());assert!(d.unresolved().is_empty());
    }
}
