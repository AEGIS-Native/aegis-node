//! Shared worker outcome contract. No platform runtime, launch, authority,
//! or claim. Native implementations must prove the original stop semantics.
use crate::Attempt;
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
