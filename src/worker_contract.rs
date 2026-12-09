//! Shared worker outcome contract. No platform runtime, launch, authority,
//! or claim. Native implementations must prove the original stop semantics.
use crate::{Attempt,Candidate};
pub const FIXED_WORKLOAD:&str="sha256-zero-16m-v1";
pub const FIXED_WORKLOAD_SHA256:&str="080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e";
pub fn fixed_artifact()->String{format!("{FIXED_WORKLOAD} SHA256={FIXED_WORKLOAD_SHA256}")}
/// Provider must distinguish a proven absence of execution from ambiguity.
/// A transport timeout, lost acknowledgement or unknown process is Uncertain.
pub enum Started<H>{Running(H),NotStarted,Uncertain}
pub enum Polled{Running,Stopped(Option<[u8;32]>),Uncertain}
/// Trusted, bounded, non-blocking adapter. Stopped means exact worker AND
/// any descendants are reaped; result digest is verified by the provider,
/// not an arbitrary worker-supplied string. Unknown must remain unknown.
pub trait WorkerProvider{
    type Handle;
    fn start(&mut self,attempt:&Attempt)->Started<Self::Handle>;
    fn poll(&mut self,handle:&mut Self::Handle)->Polled;
    fn stop(&mut self,handle:&mut Self::Handle)->bool;
}

pub enum CpuWorkerResult{
    Completed{digest:[u8;32],used_cpu_us:u64},
    ProvenStopped,
    Uncertain,
}

#[derive(Debug,PartialEq,Eq)]
pub enum CpuProgress{Interrupted,Candidate(Candidate),Uncertain}

// Shared preflight for the same original hold, lease and authority window.
// No remote claim, durable charge, launch or enforced-capacity proof here.
#[cfg(any(unix,windows))]
pub(crate) fn cpu_held_plan(
    hold:&crate::device::ClaimHold,key:&str,a:&Attempt,node:&str,device_expiry:u64,
    binding:&crate::hub_binding::HubBinding,local:&crate::admission::AdmissionGrant,
    observed:&crate::admission::ProfiledResources<'_>,enforced:&crate::admission::ProfiledResources<'_>,
    authority_deadline:u64,max_age_ms:u64,now:u64,
)->Result<(crate::admission::MissionOffer,crate::admission::AdmissionGrant,u64),crate::hub_binding::BindingDeny>{
    use crate::hub_binding::BindingDeny;
    if hold.key!=key||hold.mission!=a.scope.mission||hold.agent!=a.scope.agent||
        hold.required!=a.reservation||hold.policy_revision!=local.policy_revision||
        node!=a.scope.node||a.scope!=local.scope||a.reservation!=local.required{
        return Err(BindingDeny::LocalPermission);
    }
    let (offer,grant)=binding.admission(local,now,max_age_ms)?;
    let deadline=authority_deadline.min(grant.expires_at_ms).min(a.scope.expires_at_ms)
        .min(device_expiry).min(binding.checked_at_ms.saturating_add(max_age_ms))
        .min(observed.resources.compute.map_or(0,|v|v.expires_at_ms))
        .min(enforced.resources.compute.map_or(0,|v|v.expires_at_ms));
    if now==0||deadline<=now{return Err(BindingDeny::Stale);}
    Ok((offer,grant,deadline))
}

// A result is eligible only after an exact proven reap, within the SAME
// authority window and original charge. This predicate is not a CPU cap
// enforcement mechanism or permission to launch.
pub(crate) fn cpu_completion_valid(a:&Attempt,digest:[u8;32],used_cpu_us:u64,
    started:u64,deadline:u64,finished:u64)->bool{
    started!=0&&finished>=started&&finished<deadline&&
        a.reservation.ai_tokens==0&&used_cpu_us>0&&
        used_cpu_us<=a.reservation.compute_units&&digest!=[0;32]
}

#[cfg(test)]
mod cpu_completion_tests{
    use super::*;
    #[test]
    fn rejects_late_regressed_empty_or_excessive_completion(){
        let mut a=Attempt{scope:crate::Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),
            lease:"l".into(),epoch:1,expires_at_ms:200},id:1,
            reservation:crate::Budget{compute_units:20,ai_tokens:0}};
        assert!(cpu_completion_valid(&a,[1;32],20,100,200,199));
        assert!(!cpu_completion_valid(&a,[1;32],21,100,200,199));
        assert!(!cpu_completion_valid(&a,[1;32],0,100,200,199));
        assert!(!cpu_completion_valid(&a,[0;32],20,100,200,199));
        assert!(!cpu_completion_valid(&a,[1;32],20,100,200,200));
        assert!(!cpu_completion_valid(&a,[1;32],20,100,200,99));
        a.reservation.ai_tokens=1;
        assert!(!cpu_completion_valid(&a,[1;32],20,100,200,199));
    }
}
