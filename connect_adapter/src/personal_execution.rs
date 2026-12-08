//! One authorized personal-device CPU turn, reusable by a native wake host.
//! No network implementation, key handling, new claim or scheduler.
//! The trusted installer supplies a recovered binding/status from the
//! existing verifier, persisted local consent, and actual provider evidence.
//! Never call from a public Activity/Intent or use a diagnostic sample as
//! authority. Reuse the existing durable hold and exact Connect binding.
use crate::{BridgeError,ConnectSession,LocalAuthority,session_transport::SessionTransport,
    device_authority::{DeviceAuthority,DeviceConsentSource},
    node_enrollment::{EnrollmentBinding,Platform,StatusEvidence},
    platform_consent::{PlatformConsent,PlatformSafetySource},
    personal_cpu::{cpu_inputs,CpuWorkerEvidence}};
use aegis_node_core::{Attempt,admission::{ProfiledBudget,CPU_TIME_US_V1},
    cpu_supervisor::{self,CpuProgress,CpuWorkerResult},device::store::CpuTimeDevice};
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
