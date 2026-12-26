//! One authorized personal-device CPU turn, reusable by a native wake host.
//! No new network implementation, key handling, claim protocol or scheduler.
//! The trusted installer supplies a recovered binding/status from the
//! existing verifier, persisted local consent, and actual provider evidence.
//! Never call from a public Activity/Intent or use a diagnostic sample as
//! authority. Reuse the existing durable hold and exact Connect binding.
use crate::{BridgeError,ConnectSession,LocalAuthority,ReturnState,CpuTimeOpportunity,CpuTimeClaimedLease,session_transport::SessionTransport,
    device_authority::{DeviceAuthority,DeviceConsentSource,check_consent,verified_status_deadline},
    node_enrollment::{EnrollmentBinding,Platform,StatusEvidence},
    platform_consent::{PlatformConsent,PlatformSafetySource},
    personal_cpu::{cpu_inputs,CpuWorkerEvidence}};
use aegis_node_core::{Attempt,Candidate,Budget,admission::{ProfiledBudget,CPU_TIME_US_V1,cpu_time_v1_inputs},
    cpu_supervisor::{self,CpuProgress,CpuWorkerResult},device::{ClaimHold,store::{CpuTimeDevice,ArtifactUse}}};
use std::cell::RefCell;

/// One NEW owner-pinned CPU selection on a lawful personal-device wake.
/// The trusted host must already have reconciled its prior claim/return
/// journal, verified the independent STANDARD session against this binding,
/// and obtained the exact typed opportunity through the existing Connect read.
/// This function issues no identity or grant and does not discover work.
/// Persist the hold before the single mutation. If anything is uncertain,
/// preserve it for the existing receipt-only recovery; never send again.
pub fn claim_personal_selected<T,S,P>(
    session:&ConnectSession<T>,device:&mut CpuTimeDevice,selected:&CpuTimeOpportunity,
    pinned_issue:&str,key:&str,binding:&EnrollmentBinding,status:&StatusEvidence,
    consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,
    mut evidence:impl FnMut()->Option<CpuWorkerEvidence>,mut clock:impl FnMut()->u64,
)->Result<CpuTimeClaimedLease,BridgeError>
where T:SessionTransport,S:DeviceConsentSource,P:PlatformSafetySource{
    let deny=||BridgeError::Envelope;
    let platform=binding.platform;
    let agent=binding.identity.agent.as_deref().ok_or_else(deny)?;
    if binding.identity.node!=device.node_id()||selected.issue_id()!=pinned_issue||
        selected.parallel()||selected.required_cpu_us()==0||
        device.pending_claim().is_some()||!device.unresolved().is_empty(){
        return Err(deny());
    }
    let mut source=PlatformConsent::new(platform,consent,safety).ok_or_else(deny)?;
    let required=ProfiledBudget{profile:CPU_TIME_US_V1,budget:Budget{compute_units:selected.required_cpu_us(),ai_tokens:0}};
    let window_start=device.starts_at_ms();let window_end=device.expires_at_ms();
    let mut gate=||{
        let c=source.current_cpu_time(agent)?;
        let sample=evidence()?;
        let now=clock();
        if !sample.supports(required.budget.compute_units)||!sample.supply.matches_window(window_start,window_end){return None;}
        let w=check_consent(&binding.identity,agent,&c,now,consent_age_ms)?;
        verified_status_deadline(binding,status,status_age_ms,now)?;
        if w.limit.ai_tokens!=0||!w.allows(required.budget){return None;}
        let owner=ProfiledBudget{profile:CPU_TIME_US_V1,budget:w.limit};
        let (observed,enforced)=cpu_inputs(platform,owner,Some(sample),now)?;
        cpu_time_v1_inputs(required,owner,observed,enforced,now).ok()?;
        Some((owner,observed,enforced,now,sample.supply))
    };
    let (owner,observed,enforced,now,supply)=gate().ok_or_else(deny)?;
    if !supply.matches_device(device){return Err(deny());}
    if platform==Platform::Android{device.ensure_cpu_lease_slot(required.budget.compute_units,now)?;}
    if device.new_lease_slots(now)?==0{return Err(deny());}
    device.hold_claim(ClaimHold{key:key.into(),mission:selected.issue_id().into(),agent:agent.into(),
        policy_revision:selected.policy_revision(),required:required.budget},required,owner,observed,enforced,now)?;
    // Storage may take time. Check current policy and measured resource
    // evidence again after the durable write; an expired hold is not retried.
    let expiry=device.expires_at_ms();
    session.claim_cpu_time_selected_bound(selected,agent,&binding.identity.origin,key,|_|
        gate().is_some_and(|(_,_,_,at,current_supply)|at>=now&&at<expiry&&
            match (supply,current_supply){
                (crate::personal_cpu::CpuSupply::OwnerAllocated{..},_)=>supply==current_supply,
                (crate::personal_cpu::CpuSupply::MeasuredIdle{..},crate::personal_cpu::CpuSupply::MeasuredIdle{..})=>true,
                _=>false,
            }))
}

/// Closed diagnostics for the existing held execution; no new authority,
/// persistent state, or retry. LedgerBegin means a store error before the
/// provider callback; Settlement means a store/runtime error after entry.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum PersonalExecutionStage{
    Other,HoldMismatch,Authority,Evidence,BindingTransport,BindingReceipt,
    Admission,LedgerBegin,Settlement,WorkerUncertain
}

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
    let mut stage=PersonalExecutionStage::Other;
    execute_personal_held_diagnosed(session,device,key,attempt,binding,status,local,consent,safety,
        consent_age_ms,status_age_ms,worker_evidence,&mut stage,execute)
}

/// Same path as execute_personal_held, returning only a closed local stage.
pub fn execute_personal_held_diagnosed<T,A,S,P>(
    session:&ConnectSession<T>,device:&mut CpuTimeDevice,key:&str,attempt:Attempt,
    binding:EnrollmentBinding,status:StatusEvidence,local:A,consent:S,safety:P,
    consent_age_ms:u64,status_age_ms:u64,worker_evidence:Option<CpuWorkerEvidence>,
    stage:&mut PersonalExecutionStage,
    execute:impl FnOnce(&Attempt,u64,u64,&mut dyn FnMut()->bool)->CpuWorkerResult,
)->Result<CpuProgress,BridgeError>
where T:SessionTransport,A:LocalAuthority,S:DeviceConsentSource,P:PlatformSafetySource{
    use PersonalExecutionStage::*;
    use aegis_node_core::supervisor::RunError;
    let deny=||BridgeError::Envelope;
    *stage=HoldMismatch;
    if !device.unresolved().is_empty(){return Err(RunError::RecoveryRequired.into());}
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
    *stage=Authority;
    let source=PlatformConsent::new(platform,consent,safety).ok_or_else(deny)?;
    let mut auth=DeviceAuthority::new_enrolled(local,source,binding.clone(),consent_age_ms,status_age_ms).ok_or_else(deny)?;
    if !auth.update_verified_status(&binding,status){return Err(deny());}
    // Fail closed BEFORE the network read if local stop, status or policy
    // denies. The existing session then rereads local authority after I/O.
    let pre=auth.current_cpu_time(&attempt).ok_or_else(deny)?;
    if pre.policy_revision!=revision{return Err(deny());}
    let at=auth.now_ms();
    let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
    *stage=Evidence;
    let e=worker_evidence.ok_or_else(deny)?;
    if !e.supports(attempt.reservation.compute_units)||!e.supply.matches_device(device){return Err(deny());}
    let _=cpu_inputs(platform,p(pre.owner_limit),Some(e),at).ok_or_else(deny)?;
    let (remote,grant,now)=session.cpu_time_binding_diagnosed(&attempt,revision,&mut auth).map_err(|e|{
        *stage=match e{
            crate::CpuBindingFailure::Transport=>BindingTransport,
            crate::CpuBindingFailure::Receipt=>BindingReceipt,
            crate::CpuBindingFailure::Authority=>Authority,
            crate::CpuBindingFailure::Admission=>Admission,
        };
        deny()
    })?;
    *stage=Evidence;
    let (observed,enforced)=cpu_inputs(platform,p(grant.owner_limit),worker_evidence,now).ok_or_else(deny)?;
    *stage=Authority;
    let deadline=auth.observation_valid_until_ms().ok_or_else(deny)?;
    let cell=RefCell::new(auth);
    let mut provider_entered=false;
    let result=cpu_supervisor::execute_held_accounted(device,key,attempt,&remote,&grant,observed,enforced,deadline,
        session.max_age_ms_for_platform(),platform==Platform::Android,||cell.borrow_mut().now_ms(),
        |a,start,end|{
            provider_entered=true;
            LAST_STOP.with(|c|c.set(stop_check::NONE));
            let mut safe=||{
                let mut auth=cell.borrow_mut();
                let current=auth.current_cpu_time(a);
                let now=auth.now_ms();
                // The same conditions in the same order; each only carries a label.
                let why=if now<start{stop_check::CLOCK_BACK}else if now>=end{stop_check::DEADLINE}
                    else if !auth.observation_valid_until_ms().is_some_and(|until|now<until){stop_check::OBSERVATION}
                    else{match current{
                        None=>stop_check::OWNER_OR_DEVICE,
                        Some(g) if !(g.policy_revision==revision&&g.scope==a.scope&&
                            g.required==a.reservation&&g.allowed&&g.expires_at_ms>now)=>stop_check::GRANT,
                        Some(g) if cpu_inputs(platform,p(g.owner_limit),Some(e),now).is_none()=>stop_check::EVIDENCE,
                        Some(_)=>stop_check::NONE,
                    }};
                if why!=stop_check::NONE{LAST_STOP.with(|c|if c.get()==stop_check::NONE{c.set(why)});}
                why==stop_check::NONE
            };
            if !safe(){return CpuWorkerResult::ProvenStopped;}
            execute(a,start,end,&mut safe)
        }).map_err(|e|{
            *stage=if provider_entered{Settlement}else{match &e{
                RunError::Store(_)=>LedgerBegin,
                RunError::Binding(_)=>Admission,
                RunError::RecoveryRequired=>HoldMismatch,
                _=>Other,
            }};
            BridgeError::from(e)
        })?;
    if matches!(&result,CpuProgress::Uncertain){*stage=WorkerUncertain;}
    else{*stage=Other;}
    // Candidate is local only; submit via existing durable Connect return
    // with separately refreshed authority. Never derive new retry keys here.
    Ok(result)
}

/// Closed label of the first check that ended the last job on this thread
/// (0 = none). For the owner's status text only: never read to decide anything.
pub mod stop_check{
    pub const NONE:u8=0;pub const CLOCK_BACK:u8=1;pub const DEADLINE:u8=2;pub const OBSERVATION:u8=3;
    pub const OWNER_OR_DEVICE:u8=4;pub const GRANT:u8=5;pub const EVIDENCE:u8=6;
}
thread_local!{static LAST_STOP:std::cell::Cell<u8>=const{std::cell::Cell::new(0)};}
pub fn last_stop_check()->u8{LAST_STOP.with(|c|c.get())}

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
    dispatch_personal_candidate_inner(session,device,candidate,key,content,uses,binding,status,local,consent,safety,consent_age_ms,status_age_ms,
        |session,device,candidate,key,content,uses,binding,_,auth|session.dispatch_cpu_time(device,candidate,&binding.identity.origin,key,content,uses,auth))
}
/// Same personal-device authority path with the enrolled native signer.
/// No public Activity, caller-provided proof or legacy dispatch fallback.
pub fn dispatch_personal_candidate_verified<T,A,S,P,C>(
    session:&ConnectSession<T>,device:&CpuTimeDevice,candidate:&Candidate,key:&str,
    content:&str,uses:&[ArtifactUse],binding:EnrollmentBinding,status:StatusEvidence,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,crypto:&mut C,
)->Result<ReturnState,BridgeError>
where T:SessionTransport,A:LocalAuthority,S:DeviceConsentSource,P:PlatformSafetySource,C:crate::node_pop::DeviceCrypto{
    dispatch_personal_candidate_inner(session,device,candidate,key,content,uses,binding,status,local,consent,safety,consent_age_ms,status_age_ms,
        |session,device,candidate,key,content,uses,binding,status,auth|session.dispatch_cpu_time_verified(device,candidate,binding,status,key,content,uses,auth,crypto))
}
fn dispatch_personal_candidate_inner<T,A,S,P,F>(
    session:&ConnectSession<T>,device:&CpuTimeDevice,candidate:&Candidate,key:&str,
    content:&str,uses:&[ArtifactUse],binding:EnrollmentBinding,status:StatusEvidence,
    local:A,consent:S,safety:P,consent_age_ms:u64,status_age_ms:u64,dispatch:F,
)->Result<ReturnState,BridgeError>
where T:SessionTransport,A:LocalAuthority,S:DeviceConsentSource,P:PlatformSafetySource,
 F:FnOnce(&ConnectSession<T>,&CpuTimeDevice,&Candidate,&str,&str,&[ArtifactUse],&EnrollmentBinding,&StatusEvidence,&mut DeviceAuthority<A,PlatformConsent<S,P>>)->Result<ReturnState,BridgeError>{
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
    if !auth.update_verified_status(&binding,status.clone()){return Err(deny());}
    // Reject disabled/stale/foreign state before even reading Hub. The
    // existing dispatcher repeats local and remote checks around fsync.
    let grant=auth.current_cpu_time(a).ok_or_else(deny)?;
    if grant.policy_revision!=revision{return Err(deny());}
    dispatch(session,device,candidate,key,content,uses,&binding,&status,&mut auth)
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
            supply:crate::personal_cpu::CpuSupply::OwnerAllocated{per_wake_cpu_us:100,per_day_cpu_us:100,day_start_ms:100,day_end_ms:500},
            enforced_cpu_us:100,single_process_contained:true,memory_limit_enforced:true,exact_stop_reap_supported:true};
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        let mut d=CpuTimeDevice::create(&dir.0,"node".into(),p(budget(100)),100,500,10).unwrap();
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{
            compute:Some(Observation{availability:Availability::Available(100),observed_at_ms:100,expires_at_ms:200}),ai:None}};
        d.hold_claim(ClaimHold{key:"task-1".into(),mission:"m".into(),agent:"agent".into(),policy_revision:1,required:budget(20)},
            p(budget(20)),p(budget(100)),sample,sample,101).unwrap();
        (d,a,b,l,c,e)
    }
    fn status()->StatusEvidence{StatusEvidence{checked_at_ms:100,expires_at_ms:300}}
    #[cfg(target_os="linux")]
    #[test]
    fn linux_exclusive_claim_and_restart(){
        use crate::{LinuxCpuSample,CpuTimeClaimReceipt};
        struct Wire<'a>{calls:&'a Cell<u32>,case:&'a str}
        impl SessionTransport for Wire<'_>{
            fn cpu_time_brief_bound(&self,i:&str,a:&str,o:&str)->Result<ConnectReply,TransportError>{
                assert_eq!((i,a,o),("m","agent","https://hub.example"));
                if self.case=="unavailable"{return Err(TransportError::Unavailable);}
                let r=serde_json::json!({"request_id":"fixture","program":"linux-inventory","program_version":"1",
                    "purpose":"audit","memory_bytes":67108864,"wall_ms":2000,"output_bytes":1024,
                    "task_sha256":"01".repeat(32),"program_sha256":"02".repeat(32),
                    "input_sha256":if self.case=="changed-brief"{"ff"}else{"03"}.repeat(32),
                    "output_schema_sha256":"04".repeat(32),"criteria_sha256":"05".repeat(32),"requester_id":"requester"});
                let mut brief=serde_json::json!({"issue_id":"m","project_id":"p","execution_request":r,
                    "operation_scope":"alliance_public","visibility":"public","criteria_hash":"05".repeat(32),
                    "policy_revision":1,"state":"OPEN","mode":"ARTIFACT_NATIVE",
                    "needs":{"resources":{"profile":CPU_TIME_US_V1,"compute_units":20,"ai_tokens":0}}});
                if self.case=="private"{brief["visibility"]="private".into();}
                if self.case=="joint"{brief["operation_scope"]="joint_invited".into();}
                if self.case=="missing-brief"{brief.as_object_mut().unwrap().remove("execution_request");}
                Ok(ConnectReply{exit:0,envelope:serde_json::json!({"ok":true,"command":"issue","contract":1,
                    "as":"agent","notice":"untrusted","data":{"issue_id":"m","untrusted":{"brief":brief}}}).to_string()})
            }
            fn claim_cpu_time_verified_bound(&self,i:&str,k:&str,a:&str,o:&str)->Result<ConnectReply,TransportError>{
                assert_eq!((i,k,a,o),("m","original-1","agent","https://hub.example"));
                self.calls.set(self.calls.get()+1);
                match self.case{
                    "timeout"=>Err(TransportError::Uncertain),
                    "ok"=>Ok(ConnectReply{exit:0,envelope:serde_json::json!({"ok":true,"command":"join",
                        "contract":1,"as":"agent","data":{"holder":"agent","holder_handle":"agent","issue_id":"m",
                        "lease_id":"L","expires_at":300,"resource_profile":CPU_TIME_US_V1,"execution_mode":"NODE_VERIFIED_V2"}}).to_string()}),
                    case=>Ok(ConnectReply{exit:1,envelope:serde_json::json!({"ok":false,"command":"join",
                        "contract":1,"as":if case=="actor"{"other"}else{"agent"},
                        "error":{"code":if case=="unknown"{"UNKNOWN"}else{"CAPABILITY_DENIED"},
                        "message":"denied","retryable":case=="retry"}}).to_string()}),
                }
            }
            fn claim_cpu_time_verified_receipt_bound(&self,i:&str,k:&str,a:&str,o:&str)->Result<ConnectReply,TransportError>{
                assert_eq!((i,k,a,o),("m","original-1","agent","https://hub.example"));
                let data=if self.case=="timeout"{serde_json::json!({"status":"CLAIMED","issue_id":"m",
                    "agent_id":"agent","lease_id":"L","expires_at":300,"resource_profile":CPU_TIME_US_V1,
                    "execution_mode":"NODE_VERIFIED_V2"})}else{serde_json::json!({"status":"UNKNOWN"})};
                Ok(ConnectReply{exit:0,envelope:serde_json::json!({"ok":true,"contract":1,"as":"agent",
                    "command":"claim-receipt","data":data}).to_string()})
            }
        }
        let tmp=Temp::new();
        let (_,_,mut binding,_,consent,_)=fixture(&tmp);
        binding.platform=Platform::Linux;
        let selection=|rev|CpuTimeOpportunity::restore_cpu_time_intent("m".into(),"p".into(),rev,20,CPU_TIME_US_V1).unwrap();
        let request=crate::LinuxRequestPins{requester:"requester".into(),selection:selection(1),
            request_id:"fixture".into(),program_name:"linux-inventory".into(),program_version:"1".into(),
            purpose:"audit".into(),memory_bytes:67108864,wall_ms:2000,output_bytes:1024,
            task:[1;32],program:[2;32],input:[3;32],schema:[4;32],criteria:[5;32]};
        // The requester, provider and delegated agent are distinct. A
        // matching public task never grants a different agent or host access.
        assert_ne!(request.requester,binding.identity.owner);
        assert_ne!(Some(&request.requester),binding.identity.agent.as_ref());
        for case in ["private","joint","unavailable","changed-brief","missing-brief","bad-hash","absent","program","input","task","schema","criteria","requester","revision",
            "request-id","name","version","purpose","memory","time","output","after-hold",
            "agent","device","owner","withdrawn","owner-cap","device-only","offline-stop","disabled",
            "stop","pressure","os","safe","unknown-sample","refused","timeout","actor","unknown","retry","ok"]{
            let dir=Temp::new();
            let mut d=CpuTimeDevice::create(&dir.0,"node".into(),ProfiledBudget{profile:CPU_TIME_US_V1,budget:budget(100)},100,500,10).unwrap();
            let calls=Cell::new(0);
            let session=ConnectSession::with_transport(Wire{case,calls:&calls},"agent".into(),100).unwrap();
            let control=d.linux_owner_control().unwrap();
            if case!="disabled"{d.linux_owner_resume().unwrap();}
            let mut binding=binding.clone();
            if case=="device-only"{binding.identity.agent=None;}
            let mut reads=0;
            let sample=|_:&CpuTimeOpportunity|{
                reads+=1;
                if reads==2 && case=="stop"{return None;}
                if reads==2 && case=="offline-stop"{control.stop().unwrap();}
                let obs=|name|Observation{observed_at_ms:100,expires_at_ms:200,availability:
                    if reads==2 && case==name{Availability::Available(19)}
                    else if case=="unknown-sample"{Availability::Unknown}else{Availability::Available(100)}};
                let mut pins=request.clone();
                match case{
                    "request-id"=>pins.request_id="different".into(),"name"=>pins.program_name="other".into(),
                    "version"=>pins.program_version="2".into(),"purpose"=>pins.purpose="other".into(),
                    "memory"=>pins.memory_bytes+=1,"time"=>pins.wall_ms+=1,"output"=>pins.output_bytes+=1,
                    "after-hold" if reads==2=>pins.program_version="2".into(),
                    "program"=>pins.program=[9;32],"input"=>pins.input=[9;32],"task"=>pins.task=[9;32],
                    "schema"=>pins.schema=[9;32],"criteria"=>pins.criteria=[9;32],
                    "requester"=>pins.requester="other".into(),"revision"=>pins.selection=selection(2),_=>{}
                }
                let mut local=consent.0.clone();
                match case{
                    "agent"=>local.authorized_agent="other".into(),
                    "device"=>local.identity.node="other".into(),
                    "owner"=>local.identity.owner="other".into(),
                    "withdrawn" if reads==2=>local.enabled=false,
                    "owner-cap" if reads==2=>local.limit=budget(19),
                    _=>{}
                }
                Some(LinuxCpuSample{authenticated_request:(case!="absent").then_some(pins),
                    consent:local,spare:obs("pressure"),safe:obs("safe"),os_allowance:obs("os")})
            };
            let result=session.reserve_linux_verified(&mut d,&request,"original-1",&binding,&status(),|_|(case!="bad-hash").then_some([1;32]),sample,||110);
            assert_eq!(result.is_ok(),case=="ok","{case}");
            let sent=matches!(case,"refused"|"timeout"|"actor"|"unknown"|"retry"|"ok");
            assert_eq!(calls.get(),u32::from(sent),"{case}");
            drop(d);
            let mut d=CpuTimeDevice::open(&dir.0).unwrap();
            assert_eq!(d.linux_owner_control().unwrap().enabled(),!matches!(case,"disabled"|"offline-stop"));
            assert_eq!(d.remaining_cpu_us(),100);
            let held=sent && case!="refused";
            assert_eq!(d.pending_claim().is_some(),held,"{case}");
            if held{
                assert!(session.reserve_linux_verified(&mut d,&request,"duplicate-2",&binding,&status(),|_|panic!(),|_|panic!(),||110).is_err());
                assert!(session.recover_linux_verified(&d,&selection(2),&binding).is_err());
                let receipt=session.recover_linux_verified(&d,&selection(1),&binding).unwrap();
                assert_eq!(matches!(receipt,CpuTimeClaimReceipt::Claimed(_)),case=="timeout");
                assert!(d.pending_claim().is_some());
                assert_eq!(calls.get(),1);
            }
        }
    }

    #[test]fn personal_claim_hold_survives_uncertain_send_and_prevents_duplicate(){
        struct ClaimWire<'a>(&'a Cell<u32>);
        impl SessionTransport for ClaimWire<'_>{
            fn claim_cpu_time_bound(&self,issue:&str,key:&str,agent:&str,origin:&str)->Result<ConnectReply,TransportError>{
                assert_eq!((issue,key,agent,origin),("m","task-1","agent","https://hub.example"));
                self.0.set(self.0.get()+1);
                Err(TransportError::Configuration)
            }
        }
        let t=Temp::new();let(_old,_a,b,_l,c,e)=fixture(&t);
        let fresh=Temp::new();
        let mut d=CpuTimeDevice::create(&fresh.0,"node".into(),ProfiledBudget{profile:CPU_TIME_US_V1,budget:budget(100)},100,500,10).unwrap();
        let o=CpuTimeOpportunity::restore_cpu_time_intent("m".into(),"p".into(),1,20,CPU_TIME_US_V1).unwrap();
        let sends=Cell::new(0);let stop=Cell::new(false);
        let s=ConnectSession::with_transport(ClaimWire(&sends),"agent".into(),100).unwrap();
        assert!(claim_personal_selected(&s,&mut d,&o,"m","task-1",&b,&status(),Consent(c.0.clone()),Safety(&stop),100,100,||Some(e),||110).is_err());
        assert_eq!(sends.get(),0);assert!(d.pending_claim().is_none());
        stop.set(true);
        assert!(claim_personal_selected(&s,&mut d,&o,"m","task-1",&b,&status(),Consent(c.0.clone()),Safety(&stop),100,100,||Some(e),||110).is_err());
        assert_eq!(sends.get(),1);assert_eq!(d.remaining_cpu_us(),100);
        drop(d);let mut d=CpuTimeDevice::open(&fresh.0).unwrap();
        assert_eq!(d.pending_claim().unwrap().key,"task-1");
        assert!(claim_personal_selected(&s,&mut d,&o,"m","task-2",&b,&status(),c,Safety(&stop),100,100,||Some(e),||110).is_err());
        assert_eq!(sends.get(),1);
    }
    #[test]fn personal_claim_rechecks_capacity_after_hold_before_send(){
        let t=Temp::new();let(_old,_a,b,_l,c,e)=fixture(&t);
        let fresh=Temp::new();
        let mut d=CpuTimeDevice::create(&fresh.0,"node".into(),ProfiledBudget{profile:CPU_TIME_US_V1,budget:budget(100)},100,500,10).unwrap();
        let o=CpuTimeOpportunity::restore_cpu_time_intent("m".into(),"p".into(),1,20,CPU_TIME_US_V1).unwrap();
        let reads=Cell::new(0);let stop=Cell::new(true);let samples=Cell::new(0);
        struct NoClaim;
        impl SessionTransport for NoClaim{
            fn claim_cpu_time_bound(&self,_:&str,_:&str,_:&str,_:&str)->Result<ConnectReply,TransportError>{
                panic!("must not send after capacity drops")
            }
        }
        let s=ConnectSession::with_transport(NoClaim,"agent".into(),100).unwrap();
        assert!(claim_personal_selected(&s,&mut d,&o,"m","task-1",&b,&status(),c,Safety(&stop),100,100,
            ||{samples.set(samples.get()+1);Some(if samples.get()==1{e}else{CpuWorkerEvidence{enforced_cpu_us:19,..e}})},
            ||{reads.set(reads.get()+1);110}).is_err());
        assert_eq!(samples.get(),2);assert_eq!(reads.get(),2);
        assert!(d.pending_claim().is_some());assert_eq!(d.remaining_cpu_us(),100);
    }
    #[test]fn allocated_day_limit_cannot_change_after_reservation_or_restart(){
        let t=Temp::new();let(d,_a,_b,_l,_c,_e)=fixture(&t);
        assert!(d.matches_allocated_day(100,500,100));
        assert!(!d.matches_allocated_day(100,500,99));
        assert!(!d.matches_allocated_day(100,501,100));
        drop(d);let d=CpuTimeDevice::open(&t.0).unwrap();
        assert!(d.matches_allocated_day(100,500,100));
        assert!(!d.matches_allocated_day(100,500,200));
        assert!(d.pending_claim().is_some());
    }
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
    #[test]fn expired_original_lease_stays_held_without_read_or_worker(){
        let t=Temp::new();let(mut d,mut a,b,mut l,c,e)=fixture(&t);
        // The existing local clock is exactly 110; expiry is exclusive.
        a.scope.expires_at_ms=110;l.0.scope=a.scope.clone();l.0.expires_at_ms=110;
        let reads=Cell::new(0);let stop=Cell::new(true);
        let s=ConnectSession::with_transport(Wire(&reads),"agent".into(),100).unwrap();
        let mut stage=PersonalExecutionStage::Other;
        assert!(execute_personal_held_diagnosed(&s,&mut d,"task-1",a,b,status(),l,c,Safety(&stop),
            100,100,Some(e),&mut stage,|_,_,_,_|panic!("expired lease must not execute")).is_err());
        assert_eq!(stage,PersonalExecutionStage::Authority);
        assert_eq!(reads.get(),0);assert_eq!(d.remaining_cpu_us(),100);
        assert_eq!(d.pending_claim().unwrap().key,"task-1");
        assert!(d.unresolved().is_empty());
        drop(d);let d=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(d.pending_claim().unwrap().key,"task-1");
        assert_eq!(d.remaining_cpu_us(),100);assert!(d.unresolved().is_empty());
    }
    #[test]fn held_diagnostics_distinguish_authority_evidence_binding_and_uncertain_worker(){
        for case in 0..5{
            let t=Temp::new();let(mut d,a,b,l,c,e)=fixture(&t);
            let reads=Cell::new(0);let stop=Cell::new(case!=0);
            struct DiagnosticWire<'a>{reads:&'a Cell<u32>,case:u8}
            impl SessionTransport for DiagnosticWire<'_>{
                fn binding(&self,issue:&str)->Result<ConnectReply,TransportError>{
                    self.reads.set(self.reads.get()+1);
                    match self.case{
                        2=>Err(TransportError::Unavailable),
                        3=>Ok(ConnectReply{exit:0,envelope:serde_json::json!({"ok":true,"contract":1,
                            "command":"execution-binding","as":"agent","data":{"issue_id":issue,
                            "agent_id":"agent","lease_id":"wrong","policy_revision":1,
                            "required":{"compute_units":20,"ai_tokens":0,"profile":"cpu_time_us_v1"},
                            "checked_at":100,"expires_at":500}}).to_string()}),
                        _=>{self.reads.set(self.reads.get()-1);Wire(self.reads).binding(issue)}
                    }
                }
            }
            let s=ConnectSession::with_transport(DiagnosticWire{reads:&reads,case},"agent".into(),100).unwrap();
            let mut stage=PersonalExecutionStage::Other;
            let r=execute_personal_held_diagnosed(&s,&mut d,"task-1",a,b,status(),l,c,Safety(&stop),100,100,
                if case==1{None}else{Some(e)},&mut stage,|_,_,_,_|{
                    assert_eq!(case,4);CpuWorkerResult::Uncertain
                });
            assert_eq!(stage,match case{
                0=>PersonalExecutionStage::Authority,1=>PersonalExecutionStage::Evidence,
                2=>PersonalExecutionStage::BindingTransport,3=>PersonalExecutionStage::BindingReceipt,
                _=>PersonalExecutionStage::WorkerUncertain,
            });
            assert_eq!(reads.get(),if case<2{0}else{1});
            if case<4{assert!(r.is_err());assert!(d.pending_claim().is_some());assert_eq!(d.remaining_cpu_us(),100);}
            else{assert!(matches!(r,Ok(CpuProgress::Uncertain)));assert_eq!(d.remaining_cpu_us(),80);assert!(!d.unresolved().is_empty());}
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
        assert_eq!(reads.get(),1);assert_eq!(d.remaining_cpu_us(),93);
        drop(d);let d=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(d.candidate("lease").unwrap(),Some((c,7)));
        assert!(d.matches_allocated_day(100,500,100));
        assert!(!d.matches_allocated_day(100,500,80));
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
            assert_eq!(d.remaining_cpu_us(),93);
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
