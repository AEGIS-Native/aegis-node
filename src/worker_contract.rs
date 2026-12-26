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

// Proposed opt-in contract for a provider with independently qualified
// cumulative CPU enforcement. No change to existing provider callers.
// Sample validity controls admission and first process resume; it cannot
// extend a lease or authorize a subsequent start. Ongoing protection and
// fresh authorization remain mandatory throughout execution.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) struct CpuExecutionWindow {
    checked_at_ms:u64,
    launch_before_ms:u64,
    run_before_ms:u64,
}
impl CpuExecutionWindow {
    pub(crate) fn plan(required:u64,observed:crate::admission::Observation,
        enforced:crate::admission::Observation,authority_before:u64,
        qualification_before:u64,now:u64)->Option<Self>{
        use crate::admission::{Availability,JSON_SAFE_MAX};
        if required==0||required>JSON_SAFE_MAX||
            !observed.valid_at(now)||!enforced.valid_at(now)||
            !matches!(observed.availability,Availability::Available(n) if n>=required)||
            !matches!(enforced.availability,Availability::Available(n) if n>=required)||
            authority_before>JSON_SAFE_MAX||qualification_before>JSON_SAFE_MAX{
            return None;
        }
        let run_before_ms=authority_before.min(qualification_before);
        let launch_before_ms=run_before_ms.min(observed.expires_at_ms).min(enforced.expires_at_ms);
        if launch_before_ms<=now{return None;}
        Some(Self{checked_at_ms:now,launch_before_ms,run_before_ms})
    }
    pub(crate) fn permits_start(self,now:u64)->bool{
        self.checked_at_ms<=now&&now<self.launch_before_ms
    }
    // This is only a time predicate for the SAME already-started invocation,
    // not a reusable start grant. Caller must continuously check local stop,
    // Job containment, CPU/memory, power and current authenticated authority.
    pub(crate) fn permits_running(self,now:u64,current_authority_before:u64,
        safety_clear:bool)->bool{
        safety_clear&&self.checked_at_ms<=now&&now<self.run_before_ms&&
            now<current_authority_before
    }
    /// A slow local authority/safety read must not authorize the worker
    /// at the earlier timestamp. A denied observation cannot revive a turn.
    pub(crate) fn permits_safety_interval(self,starting:bool,last:u64,before:u64,after:u64,
        current_authority_before:u64,safety_clear:bool)->bool{
        if !safety_clear||before<last||after<before{return false;}
        if starting{
            self.permits_start(before)&&self.permits_start(after)&&after<current_authority_before
        }else{
            self.permits_running(before,current_authority_before,true)&&
                self.permits_running(after,current_authority_before,true)
        }
    }
    pub(crate) fn run_before_ms(self)->u64{self.run_before_ms}
}

#[cfg(test)]
mod cpu_execution_window_tests{
    use super::*;
    use crate::admission::{Observation,Availability};
    fn sample(n:u64)->Observation{
        Observation{availability:Availability::Available(n),observed_at_ms:1000,expires_at_ms:2000}
    }
    #[test]fn sample_expiry_blocks_new_start_but_not_already_contained_turn(){
        let w=CpuExecutionWindow::plan(20,sample(100),sample(50),8000,7000,1001).unwrap();
        assert!(w.permits_start(1999));
        assert!(!w.permits_start(2000));
        assert!(w.permits_running(2000,8000,true));
        assert_eq!(w.run_before_ms(),7000);
        assert!(!w.permits_running(7000,8000,true));
        assert!(!w.permits_running(6000,5500,true));
        assert!(!w.permits_running(2001,8000,false));
        assert!(!w.permits_running(1000,8000,true));
        assert!(!w.permits_running(7000,9000,true)); // refresh cannot extend original deadline
    }
    #[test]fn slow_safety_read_never_extends_launch_or_running_window(){
        let w=CpuExecutionWindow::plan(20,sample(100),sample(50),8000,7000,1001).unwrap();
        for (starting,last,before,after,authority,clear,want) in [
            (true,1001,1001,1999,8000,true,true),
            (true,1001,1999,2000,8000,true,false),
            (true,1001,2000,2001,8000,true,false),
            (true,1001,1002,1003,1003,true,false),
            (true,1002,1001,1003,8000,true,false),
            (true,1001,1003,1002,8000,true,false),
            (true,1001,1002,1003,8000,false,false),
            (false,1999,2000,2001,8000,true,true),
            (false,2000,6998,6999,8000,true,true),
            (false,2000,6999,7000,8000,true,false),
            (false,2000,5500,5501,5501,true,false),
            (false,2001,2000,2001,8000,true,false),
            (false,2000,2002,2001,8000,true,false),
            (false,2000,2001,2002,8000,false,false),
        ]{assert_eq!(w.permits_safety_interval(starting,last,before,after,authority,clear),want);}
    }
    #[test]fn stale_unknown_underqualified_or_expired_authority_denied(){
        assert!(CpuExecutionWindow::plan(20,sample(100),sample(50),8000,7000,2000).is_none());
        assert!(CpuExecutionWindow::plan(20,sample(19),sample(50),8000,7000,1001).is_none());
        assert!(CpuExecutionWindow::plan(20,sample(100),sample(19),8000,7000,1001).is_none());
        let unknown=Observation{availability:Availability::Unknown,..sample(100)};
        assert!(CpuExecutionWindow::plan(20,unknown,sample(50),8000,7000,1001).is_none());
        assert!(CpuExecutionWindow::plan(20,sample(100),sample(50),1001,7000,1001).is_none());
        assert!(CpuExecutionWindow::plan(20,sample(100),sample(50),8000,1001,1001).is_none());
        assert!(CpuExecutionWindow::plan(0,sample(100),sample(50),8000,7000,1001).is_none());
    }
}

#[cfg(windows)]
pub(crate) fn cpu_held_execution_plan(
    hold:&crate::device::ClaimHold,key:&str,a:&Attempt,node:&str,device_expiry:u64,
    binding:&crate::hub_binding::HubBinding,local:&crate::admission::AdmissionGrant,
    observed:&crate::admission::ProfiledResources<'_>,enforced:&crate::admission::ProfiledResources<'_>,
    authority_deadline:u64,qualification_deadline:u64,max_age_ms:u64,now:u64,
)->Result<(crate::admission::MissionOffer,crate::admission::AdmissionGrant,CpuExecutionWindow),crate::hub_binding::BindingDeny>{
    use crate::hub_binding::BindingDeny;
    // Reuse the existing exact held-attempt and launch deadline validation.
    let (offer,grant,_)=cpu_held_plan(hold,key,a,node,device_expiry,binding,local,
        observed,enforced,authority_deadline,max_age_ms,now)?;
    let authority=authority_deadline.min(grant.expires_at_ms).min(a.scope.expires_at_ms)
        .min(device_expiry).min(binding.checked_at_ms.saturating_add(max_age_ms));
    let window=CpuExecutionWindow::plan(a.reservation.compute_units,
        observed.resources.compute.ok_or(BindingDeny::Stale)?,
        enforced.resources.compute.ok_or(BindingDeny::Stale)?,
        authority,qualification_deadline,now).ok_or(BindingDeny::Stale)?;
    Ok((offer,grant,window))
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
