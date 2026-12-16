//! Local execution cycle over the existing durable device reservation.
//! OS/Connect supplies the authenticated grant and trusted worker provider.
//! Never execute an arbitrary command supplied by a mission or a feed.
use crate::{Attempt,Candidate};
use crate::admission::{AdmissionGrant,MissionOffer,Resources};
use crate::device::store::{DurableDevice,StoreError};
use crate::hub_binding::{HubBinding,BindingDeny};

pub use crate::worker_contract::{Started,Polled,WorkerProvider};
#[derive(Debug)]
pub enum RunError{Store(StoreError),Binding(BindingDeny),Busy,RecoveryRequired,NotStarted,Uncertain}
impl From<StoreError> for RunError{fn from(e:StoreError)->Self{Self::Store(e)}}
#[derive(Debug,PartialEq,Eq)]
pub enum Progress{Idle,Running,Interrupted,Candidate(Candidate)}
struct Active<H>{attempt:Attempt,revision:u64,deadline:u64,last_now:u64,handle:H,bound:bool}
/// One provider slot per supervisor. The device store remains the only
/// reservation authority. For parallel workers use a bounded owner-reviewed
/// provider, not independent stores or duplicated allocation windows.
pub struct Supervisor<P:WorkerProvider>{
    store:DurableDevice,provider:P,active:Option<Active<P::Handle>>,blocked:bool,
}
impl<P:WorkerProvider> Supervisor<P>{
    pub fn new(store:DurableDevice,provider:P)->Self{
        let blocked=store.has_unresolved();
        Self{store,provider,active:None,blocked}
    }
    pub fn store(&self)->&DurableDevice{&self.store}
    /// Trusted owner composition only: serialize the existing claim selection
    /// against this same device/provider slot. No second lock or allocation.
    /// The callback is local trusted code, not remotely selected behavior.
    /// Never enter during worker recovery, active execution or a pending hold.
    pub fn with_idle_claim_store<T>(&mut self,select:impl FnOnce(&mut DurableDevice)->T)->Result<T,RunError>{
        if self.blocked{return Err(RunError::RecoveryRequired);}
        if self.active.is_some()||self.store.pending_claim().is_some(){return Err(RunError::Busy);}
        Ok(select(&mut self.store))
    }
    /// Trusted serialized owner adapter has already proved the exact held
    /// task never reached remote claim or has terminal unstarted proof.
    /// Never a generic clear, refund, or bypass of worker recovery.
    pub fn release_proven_unstarted_claim(&mut self,key:&str,now:u64)->Result<(),RunError>{
        if self.blocked{return Err(RunError::RecoveryRequired);}
        if self.active.is_some(){return Err(RunError::Busy);}
        self.store.release_proven_unstarted_claim(key,now)?;Ok(())
    }
    /// Production adapter path: exact authenticated current Hub binding and
    /// independently supplied current local grant are both mandatory. The
    /// caller must obtain the binding from the authenticated Connect client.
    pub fn start_bound(&mut self,a:Attempt,binding:&HubBinding,local:&AdmissionGrant,r:Resources,now:u64,max_age_ms:u64)->Result<(),RunError>{
        let (offer,grant)=binding.admission(local,now,max_age_ms).map_err(RunError::Binding)?;
        // The grant must be for this exact attempt before a new durable
        // lease is registered. A remote listing alone cannot allocate it.
        if a.scope!=grant.scope||a.reservation!=grant.required{return Err(RunError::Binding(BindingDeny::LocalPermission))}
        self.start_inner(a,&offer,&grant,r,now,true,None)
    }
    /// Exact held task identity comes from the trusted local claim receipt,
    /// never from mission text or by guessing from the held mission id.
    fn start_bound_held(&mut self,key:&str,a:Attempt,binding:&HubBinding,local:&AdmissionGrant,
        r:Resources,now:u64,max_age_ms:u64)->Result<(),RunError>{
        let (offer,grant)=binding.admission(local,now,max_age_ms).map_err(RunError::Binding)?;
        if a.scope!=grant.scope||a.reservation!=grant.required{return Err(RunError::Binding(BindingDeny::LocalPermission));}
        self.start_inner(a,&offer,&grant,r,now,true,Some(key))
    }
    /// Drive exactly one already authorized assignment trigger. The existing
    /// OS event loop calls this on arrival and on its normal ticks; this is
    /// NOT another scheduler, queue, lease claimant or permission authority.
    /// A duplicate trigger cannot launch a second worker or replace an exact
    /// persisted candidate. A candidate is only a result for guarded return.
    pub fn drive_bound(&mut self,a:&Attempt,r:Resources,now:u64,binding:Option<&HubBinding>,
        local:Option<&AdmissionGrant>,max_age_ms:u64)->Result<Progress,RunError>{
        self.drive_bound_inner(a,r,now,binding,local,max_age_ms,None)
    }
    /// Same active/candidate/replay handling, but a new worker may only
    /// start by consuming the exact durable preclaim hold.
    pub fn drive_bound_held(&mut self,key:&str,a:&Attempt,r:Resources,now:u64,binding:Option<&HubBinding>,
        local:Option<&AdmissionGrant>,max_age_ms:u64)->Result<Progress,RunError>{
        self.drive_bound_inner(a,r,now,binding,local,max_age_ms,Some(key))
    }
    fn drive_bound_inner(&mut self,a:&Attempt,r:Resources,now:u64,binding:Option<&HubBinding>,
        local:Option<&AdmissionGrant>,max_age_ms:u64,hold:Option<&str>)->Result<Progress,RunError>{
        if self.blocked{return Err(RunError::RecoveryRequired)}
        if let Some(active)=&self.active{
            // An unrelated event must not cancel the currently held worker.
            if !active.bound||&active.attempt!=a{return Err(RunError::Busy)}
            return self.tick_bound(now,binding,local,max_age_ms)
        }
        if let Some(candidate)=self.store.candidate(&a.scope.lease)?{
            if candidate.attempt!=*a||candidate.policy_revision.is_none(){
                return Err(RunError::RecoveryRequired)
            }
            return Ok(Progress::Candidate(candidate))
        }
        // A repeated START of an attempt this device already stopped (for example after a
        // host restart reset the caller's cursor) is terminal, never a second debit or launch.
        if self.store.interrupted_attempt(a){return Ok(Progress::Interrupted)}
        let (binding,local)=binding.zip(local).ok_or(RunError::Binding(BindingDeny::LocalPermission))?;
        // Only a provider-proven NotStarted whose durable stop succeeded is a
        // closed lease, not a fault: the resident loop must be able to move on.
        // Uncertain or a failed persist stay errors and keep the device blocked.
        let started=match hold{
            Some(key)=>self.start_bound_held(key,a.clone(),binding,local,r,now,max_age_ms),
            None=>self.start_bound(a.clone(),binding,local,r,now,max_age_ms),
        };
        match started{
            Ok(())=>Ok(Progress::Running),
            Err(RunError::NotStarted)=>Ok(Progress::Interrupted),
            Err(e)=>Err(e),
        }
    }
    /// Original immutable deadline of this exact active bound attempt.
    pub fn bound_deadline(&self,a:&Attempt)->Option<u64>{
        self.active.as_ref().filter(|x|x.bound&&&x.attempt==a).map(|x|x.deadline)
    }
    /// A confirmed transient Hub read failure is not revocation. Retain only
    /// the existing handle, with independently current local permission and
    /// the original deadline. Never poll, finish, launch or extend on this path.
    pub fn hold_bound_unavailable(&mut self,a:&Attempt,now:u64,local:Option<&AdmissionGrant>)->Result<Progress,RunError>{
        if self.blocked{return Err(RunError::RecoveryRequired)}
        let Some(active)=self.active.as_mut() else{return Err(RunError::Binding(BindingDeny::LocalPermission))};
        if !active.bound||&active.attempt!=a{return Err(RunError::Busy)}
        if Self::valid_local(active,now,local){active.last_now=now;return Ok(Progress::Running)}
        self.tick_inner(now,None)
    }
    /// Legacy local-only path. A Hub-bound worker must use tick_bound.
    pub fn start(&mut self,a:Attempt,o:&MissionOffer,g:&AdmissionGrant,r:Resources,now:u64)->Result<(),RunError>{
        self.start_inner(a,o,g,r,now,false,None)
    }
    fn start_inner(&mut self,a:Attempt,o:&MissionOffer,g:&AdmissionGrant,r:Resources,now:u64,bound:bool,hold:Option<&str>)->Result<(),RunError>{
        if self.blocked{return Err(RunError::RecoveryRequired)}
        if self.active.is_some(){return Err(RunError::Busy)}
        // A resident owns one durable device for many successive leases.
        // Register an absent authenticated lease in that same store, never
        // reset a prior lease/tombstone or create a new allocation window.
        // Registration itself does not debit capacity; begin() remains the
        // sole reservation boundary. Legacy local-only callers register first.
        if let Some(key)=hold{
            // Atomic transfer and existing final admission; persistence
            // precedes provider.start just as on the legacy path.
            self.store.begin_held_claim(key,a.clone(),g.owner_limit,o,g,r,now)?;
        }else{
            if bound&&self.store.phase(&a.scope.lease).is_none(){
                self.store.register(a.scope.clone(),g.owner_limit,now)?;
            }
            self.store.begin(a.clone(),o,g,r,now)?;
        }
        let deadline=g.expires_at_ms.min(a.scope.expires_at_ms).min(self.store.expires_at_ms());
        match self.provider.start(&a){
            Started::Running(handle)=>{
                self.active=Some(Active{attempt:a,revision:o.policy_revision,deadline,last_now:now,handle,bound});Ok(())
            }
            Started::NotStarted=>{
                if let Err(e)=self.store.confirm_stopped(&a){self.blocked=true;return Err(e.into())}
                Err(RunError::NotStarted)
            }
            Started::Uncertain=>{self.blocked=true;Err(RunError::Uncertain)}
        }
    }
    fn stopped(&mut self,a:&Attempt)->Result<Progress,RunError>{
        if let Err(e)=self.store.confirm_stopped(a){self.blocked=true;return Err(e.into())}
        Ok(Progress::Interrupted)
    }
    /// Current grant comes from the authenticated adapter on every tick.
    /// None covers unavailable/revoked/changed policy. No renewal of the
    /// original deadline or resource reservation by a later grant.
    pub fn tick(&mut self,now:u64,current:Option<&AdmissionGrant>)->Result<Progress,RunError>{
        // Do not let a caller bypass the authenticated binding requirement by
        // accidentally using the legacy tick entry point.
        let current=if self.active.as_ref().is_some_and(|a|a.bound){None}else{current};
        self.tick_inner(now,current)
    }
    /// Every poll requires a fresh exact Hub binding and local grant.
    /// Missing, stale or changed inputs cancel the old worker; no relabeling.
    pub fn tick_bound(&mut self,now:u64,binding:Option<&HubBinding>,local:Option<&AdmissionGrant>,max_age_ms:u64)->Result<Progress,RunError>{
        let validated=binding.zip(local).and_then(|(b,g)|b.admission(g,now,max_age_ms).ok()).map(|(_,g)|g);
        self.tick_inner(now,validated.as_ref())
    }
    fn valid_local(a:&Active<P::Handle>,now:u64,current:Option<&AdmissionGrant>)->bool{
        let b=a.attempt.reservation;
        now>=a.last_now&&now<a.deadline&&current.is_some_and(|g|
            g.allowed&&g.scope==a.attempt.scope&&g.policy_revision==a.revision&&
            g.required==b&&g.owner_limit.compute_units>=b.compute_units&&
            g.owner_limit.ai_tokens>=b.ai_tokens&&now<g.expires_at_ms&&
            g.expires_at_ms<=g.scope.expires_at_ms)
    }
    fn tick_inner(&mut self,now:u64,current:Option<&AdmissionGrant>)->Result<Progress,RunError>{
        if self.blocked{return Err(RunError::RecoveryRequired)}
        let Some(mut a)=self.active.take() else{return Ok(Progress::Idle)};
        if !Self::valid_local(&a,now,current){
            if self.provider.stop(&mut a.handle){return self.stopped(&a.attempt)}
            self.active=Some(a);self.blocked=true;return Err(RunError::Uncertain)
        }
        a.last_now=now;
        match self.provider.poll(&mut a.handle){
            Polled::Running=>{self.active=Some(a);Ok(Progress::Running)}
            Polled::Uncertain=>{self.active=Some(a);self.blocked=true;Err(RunError::Uncertain)}
            Polled::Stopped(None)=>self.stopped(&a.attempt),
            Polled::Stopped(Some(digest))=>{
                match self.store.finish(&a.attempt,digest,now){
                    Ok(c)=>Ok(Progress::Candidate(c)),
                    Err(e)=>{self.blocked=true;Err(e.into())}
                }
            }
        }
    }
    /// Retry stopping only the same live handle. Never create a replacement
    /// worker to recover an uncertain launch. Charged budget is not refunded.
    pub fn cancel(&mut self)->Result<Progress,RunError>{
        let Some(mut a)=self.active.take() else{
            return if self.blocked{Err(RunError::RecoveryRequired)}else{Ok(Progress::Idle)}
        };
        if !self.provider.stop(&mut a.handle){
            self.active=Some(a);self.blocked=true;return Err(RunError::Uncertain)
        }
        let r=self.stopped(&a.attempt)?;
        self.blocked=self.store.has_unresolved();Ok(r)
    }
    /// A reviewer asked for a REVISE of the candidate this lease returned: reopen the same lease for the author's next attempt (id last+1, charged as any
    /// attempt, no refund). Only with no live worker (Busy otherwise) and no unresolved attempt; the exact candidate, scope and recovery rules are the store's.
    pub fn reopen_for_revision(&mut self,c:&Candidate,now:u64)->Result<(),RunError>{
        if self.active.is_some(){return Err(RunError::Busy)}
        self.store.reopen_for_revision(c,now)?;Ok(())
    }
    /// On restart or ambiguous launch, a trusted supervisor/OS reconciliation
    /// must prove exact old worker stop/reap before this method is called.
    /// Do not use a bare PID or a network assertion as that proof.
    pub fn confirm_recovered_stop(&mut self,a:&Attempt)->Result<(),RunError>{
        if self.active.is_some(){return Err(RunError::Busy)}
        self.store.confirm_stopped(a)?;
        self.blocked=self.store.has_unresolved();Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::{Budget,Scope,Phase};
    use crate::admission::{Observation,Availability};
    use crate::device::DeviceWindow;
    use std::{fs,path::PathBuf,os::unix::fs::DirBuilderExt,sync::atomic::{AtomicU64,Ordering}};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("aegis-cycle-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p)}}
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn b(c:u64,a:u64)->Budget{Budget{compute_units:c,ai_tokens:a}}
    fn fixture()->(Attempt,MissionOffer,AdmissionGrant,Resources){
        let scope=Scope{mission:"m".into(),agent:"a".into(),node:"node".into(),lease:"l".into(),epoch:1,expires_at_ms:1000};
        let required=b(20,30);let obs=Some(Observation{availability:Availability::Available(100),observed_at_ms:100,expires_at_ms:999});
        (Attempt{scope:scope.clone(),id:1,reservation:required},MissionOffer{mission:"m".into(),policy_revision:1,open:true,required},
        AdmissionGrant{scope,policy_revision:1,required,owner_limit:b(100,100),allowed:true,expires_at_ms:900},Resources{compute:obs,ai:obs})
    }
    fn store(t:&Temp,a:&Attempt)->DurableDevice{
        let w=DeviceWindow::new("node".into(),b(100,100),100,1000,10).unwrap();
        let mut s=DurableDevice::create(&t.0,w).unwrap();s.register(a.scope.clone(),b(100,100),100).unwrap();s
    }
    struct Fake{starts:u32,stops:u32,mode:u8,poll:u8,stop_ok:bool}
    impl WorkerProvider for Fake{
        type Handle=();
        fn start(&mut self,_:&Attempt)->Started<()>{
            self.starts+=1;match self.mode{0=>Started::Running(()),1=>Started::NotStarted,_=>Started::Uncertain}
        }
        fn poll(&mut self,_:&mut ())->Polled{match self.poll{0=>Polled::Running,1=>Polled::Stopped(Some([1;32])),2=>Polled::Stopped(None),_=>Polled::Uncertain}}
        fn stop(&mut self,_:&mut ())->bool{self.stops+=1;self.stop_ok}
    }
    fn fake()->Fake{Fake{starts:0,stops:0,mode:0,poll:1,stop_ok:true}}
    // Actual isolated child process fixture, not a production worker adapter.
    // The known digest is accepted only for the exact synthetic bytes "abc".
    const ABC_SHA256:[u8;32]=[0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad];
    #[test]fn worker_fixture(){
        let Some(path)=std::env::var_os("AEGIS_NODE_CYCLE_TEST_ARTIFACT")else{return};
        if std::env::var_os("AEGIS_NODE_CYCLE_TEST_WAIT").is_some(){loop{std::thread::park()}}
        fs::write(path,b"abc").unwrap();
    }
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
    struct RealFixture{artifact:PathBuf,wait:bool}
    impl WorkerProvider for RealFixture{
        type Handle=ChildGuard;
        fn start(&mut self,_:&Attempt)->Started<ChildGuard>{
            use std::process::{Command,Stdio};
            let mut cmd=Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact","supervisor::tests::worker_fixture"])
                .env_clear().env("AEGIS_NODE_CYCLE_TEST_ARTIFACT",&self.artifact)
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            if self.wait{cmd.env("AEGIS_NODE_CYCLE_TEST_WAIT","1");}
            match cmd.spawn(){Ok(c)=>Started::Running(ChildGuard(c)),Err(_)=>Started::NotStarted}
        }
        fn poll(&mut self,h:&mut ChildGuard)->Polled{
            match h.0.try_wait(){
                Ok(None)=>Polled::Running,
                Ok(Some(status))=>Polled::Stopped(
                    (status.success()&&fs::read(&self.artifact).ok().as_deref()==Some(b"abc")).then_some(ABC_SHA256)),
                Err(_)=>Polled::Uncertain,
            }
        }
        fn stop(&mut self,h:&mut ChildGuard)->bool{
            if h.0.try_wait().ok().flatten().is_some(){return true}
            h.0.kill().is_ok()&&h.0.wait().is_ok()
        }
    }
    #[test]fn unresolved_predicate_matches_durable_list_before_during_and_after_recovery(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let w=DeviceWindow::new("node".into(),b(100,100),100,1000,10).unwrap();
        let store=DurableDevice::create(&t.0,w).unwrap();
        let mut s=Supervisor::new(store,fake());
        assert!(!s.store.has_unresolved());
        s.start(a.clone(),&o,&g,r,101).unwrap();
        assert!(s.store.has_unresolved());
        assert_eq!(s.store.unresolved(),vec![a.clone()]);
        drop(s);
        let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        assert!(s.store.has_unresolved());
        assert!(matches!(s.with_idle_claim_store(|_|panic!("unresolved must not select")),Err(RunError::RecoveryRequired)));
        s.confirm_recovered_stop(&a).unwrap();
        assert!(!s.store.has_unresolved());
        assert!(s.store.unresolved().is_empty());
        assert_eq!(s.store.remaining(),b(80,70));
    }
    #[test]fn held_release_is_exact_idle_and_never_refunds_worker(){
        use crate::device::ClaimHold;
        let t=Temp::new();let(a,o,g,r)=fixture();
        let w=DeviceWindow::new("node".into(),b(100,100),100,1000,10).unwrap();
        let mut store=DurableDevice::create(&t.0,w).unwrap();
        let hold=ClaimHold{key:"task-1".into(),mission:a.scope.mission.clone(),agent:a.scope.agent.clone(),
            policy_revision:o.policy_revision,required:a.reservation};
        store.hold_claim(hold.clone(),r,101).unwrap();drop(store);
        let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        assert!(s.release_proven_unstarted_claim("wrong",102).is_err());
        assert_eq!(s.store.pending_claim(),Some(&hold));
        assert!(matches!(s.with_idle_claim_store(|_|panic!("pending hold must not select")),Err(RunError::Busy)));
        s.release_proven_unstarted_claim("task-1",102).unwrap();
        assert_eq!(s.with_idle_claim_store(|store|store.remaining()).unwrap(),b(100,100));
        assert_eq!(s.store.remaining(),b(100,100));assert_eq!(s.provider.starts,0);
        assert!(s.release_proven_unstarted_claim("task-1",103).is_err());
        let binding=HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
            lease_id:a.scope.lease.clone(),policy_revision:1,required:a.reservation,checked_at_ms:103,expires_at_ms:1000};
        assert_eq!(s.drive_bound(&a,r,103,Some(&binding),Some(&g),30_000).unwrap(),Progress::Running);
        assert!(matches!(s.release_proven_unstarted_claim("task-1",104),Err(RunError::Busy)));
        assert!(matches!(s.with_idle_claim_store(|_|panic!("active worker must not select")),Err(RunError::Busy)));
        drop(s);let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        assert!(matches!(s.release_proven_unstarted_claim("task-1",105),Err(RunError::RecoveryRequired)));
        assert!(matches!(s.with_idle_claim_store(|_|panic!("unresolved worker must not select")),Err(RunError::RecoveryRequired)));
        assert_eq!(s.store.remaining(),b(80,70));
    }
    #[test]fn held_start_uses_original_worker_boundary_and_survives_replay(){
        use crate::device::ClaimHold;
        let t=Temp::new();let(a,o,g,r)=fixture();
        let w=DeviceWindow::new("node".into(),b(100,100),100,1000,10).unwrap();
        let mut store=DurableDevice::create(&t.0,w).unwrap();
        let hold=ClaimHold{key:"task-1".into(),mission:a.scope.mission.clone(),agent:a.scope.agent.clone(),
            policy_revision:o.policy_revision,required:a.reservation};
        store.hold_claim(hold.clone(),r,101).unwrap();drop(store);
        let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        let binding=HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
            lease_id:a.scope.lease.clone(),policy_revision:1,required:a.reservation,checked_at_ms:102,expires_at_ms:1000};
        assert!(s.drive_bound(&a,r,102,Some(&binding),Some(&g),30_000).is_err());
        assert!(s.drive_bound_held("wrong",&a,r,102,Some(&binding),Some(&g),30_000).is_err());
        assert!(s.drive_bound_held("task-1",&a,r,102,None,Some(&g),30_000).is_err());
        assert_eq!(s.provider.starts,0);assert_eq!(s.store.pending_claim(),Some(&hold));
        assert_eq!(s.drive_bound_held("task-1",&a,r,103,Some(&binding),Some(&g),30_000).unwrap(),Progress::Running);
        assert_eq!(s.store.remaining(),b(80,70));assert!(s.store.pending_claim().is_none());
        let result=s.drive_bound_held("task-1",&a,r,104,Some(&binding),Some(&g),30_000).unwrap();
        assert!(matches!(&result,Progress::Candidate(_)));
        assert_eq!(s.drive_bound_held("task-1",&a,r,105,Some(&binding),Some(&g),30_000).unwrap(),result);
        assert_eq!(s.provider.starts,1);assert_eq!(s.store.remaining(),b(80,70));drop(s);
        let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        assert_eq!(s.drive_bound_held("task-1",&a,r,106,Some(&binding),Some(&g),30_000).unwrap(),result);
        assert_eq!(s.provider.starts,0);assert_eq!(s.store.remaining(),b(80,70));
    }
    #[test]fn supervisor_reopens_for_revision_only_the_exact_candidate_with_no_live_worker(){
        let t=Temp::new();let (a,_,g,r)=fixture();
        let w=DeviceWindow::new("node".into(),b(100,100),100,1000,10).unwrap();
        let mut s=Supervisor::new(DurableDevice::create(&t.0,w).unwrap(),fake());
        let binding=|a:&Attempt,at:u64|HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),lease_id:a.scope.lease.clone(),policy_revision:1,required:a.reservation,checked_at_ms:at,expires_at_ms:a.scope.expires_at_ms};
        let first=binding(&a,101);
        assert_eq!(s.drive_bound(&a,r,101,Some(&first),Some(&g),30_000).unwrap(),Progress::Running);
        let c=match s.drive_bound(&a,r,102,Some(&first),Some(&g),30_000).unwrap(){Progress::Candidate(c)=>c,x=>panic!("{:?}",x)};
        let mut other=c.clone();other.artifact_sha256=[9;32];
        assert!(matches!(s.reopen_for_revision(&other,103),Err(RunError::Store(_))),"another candidate");
        s.reopen_for_revision(&c,103).unwrap();
        assert_eq!(s.store.phase("l"),Some(Phase::Ready));assert_eq!(s.store.remaining(),b(80,70),"no refund");
        // the revision attempt is last_id+1 and is charged as any attempt; the old id stays a Replay
        let mut a2=a.clone();a2.id=2;
        assert!(s.start_bound(a.clone(),&first,&g,r,104,30_000).is_err(),"id 1 is a Replay");
        s.start_bound(a2.clone(),&binding(&a2,104),&g,r,104,30_000).unwrap();
        assert_eq!(s.store.remaining(),b(60,40));
        assert!(matches!(s.reopen_for_revision(&c,105),Err(RunError::Busy)),"a live worker: Busy");
    }
    #[test]fn resident_registers_only_exact_new_leases_in_one_durable_window(){
        let t=Temp::new();let (a,_,g,r)=fixture();
        let w=DeviceWindow::new("node".into(),b(60,70),100,1000,10).unwrap();
        let mut s=Supervisor::new(DurableDevice::create(&t.0,w).unwrap(),fake());
        let binding=|a:&Attempt,at:u64|HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),lease_id:a.scope.lease.clone(),policy_revision:1,required:a.reservation,checked_at_ms:at,expires_at_ms:a.scope.expires_at_ms};
        let first=binding(&a,101);
        let mut denied=g.clone();denied.allowed=false;
        assert!(s.start_bound(a.clone(),&first,&denied,r,101,30_000).is_err());
        let mut wrong=a.clone();wrong.scope.lease="wrong".into();
        assert!(s.start_bound(wrong,&first,&g,r,101,30_000).is_err());
        assert!(s.store.phase("l").is_none()&&s.store.phase("wrong").is_none());
        assert_eq!(s.store.remaining(),b(60,70));
        assert_eq!(s.drive_bound(&a,r,101,Some(&first),Some(&g),30_000).unwrap(),Progress::Running);
        let c=match s.drive_bound(&a,r,102,Some(&first),Some(&g),30_000).unwrap(){Progress::Candidate(c)=>c,x=>panic!("{:?}",x)};
        assert_eq!(s.drive_bound(&a,r,103,Some(&first),Some(&g),30_000).unwrap(),Progress::Candidate(c.clone()));
        assert_eq!(s.provider.starts,1);assert_eq!(s.store.remaining(),b(40,40));
        let mut a2=a.clone();a2.scope.lease="l-2".into();a2.scope.mission="m-2".into();
        let mut g2=g.clone();g2.scope=a2.scope.clone();let second=binding(&a2,104);
        assert_eq!(s.drive_bound(&a2,r,104,Some(&second),Some(&g2),30_000).unwrap(),Progress::Running);
        assert!(matches!(s.drive_bound(&a2,r,105,Some(&second),Some(&g2),30_000).unwrap(),Progress::Candidate(_)));
        assert_eq!(s.provider.starts,2);assert_eq!(s.store.remaining(),b(20,10));drop(s);
        let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        assert_eq!(s.store.candidate("l").unwrap(),Some(c));
        let mut a3=a2.clone();a3.scope.lease="l-3".into();a3.scope.mission="m-3".into();
        let mut g3=g2.clone();g3.scope=a3.scope.clone();let third=binding(&a3,106);
        assert!(s.drive_bound(&a3,r,106,Some(&third),Some(&g3),30_000).is_err());
        assert_eq!(s.provider.starts,0);assert_eq!(s.store.remaining(),b(20,10));
        assert!(s.store.candidate("l-3").unwrap().is_none());
    }
    #[test]fn real_child_execution_and_revocation_cycle(){
        use std::time::{Instant,Duration};
        let t=Temp::new();let(a,o,g,r)=fixture();
        let artifact=t.0.join("fixture.out");let mut s=Supervisor::new(store(&t,&a),RealFixture{artifact:artifact.clone(),wait:false});
        s.start(a.clone(),&o,&g,r,101).unwrap();
        let until=Instant::now()+Duration::from_secs(10);
        let c=loop{
            match s.tick(102,Some(&g)).unwrap(){
                Progress::Running=>{assert!(Instant::now()<until);std::thread::sleep(Duration::from_millis(10))}
                Progress::Candidate(c)=>break c,
                x=>panic!("unexpected progress: {:?}",x),
            }
        };
        assert_eq!(fs::read(artifact).unwrap(),b"abc");assert_eq!(c.artifact_sha256,ABC_SHA256);
        assert_eq!(s.store.remaining(),b(80,70));drop(s);
        assert_eq!(DurableDevice::open(&t.0).unwrap().candidate("l").unwrap(),Some(c));
        let t=Temp::new();let(a,o,g,r)=fixture();let artifact=t.0.join("fixture.out");
        let mut s=Supervisor::new(store(&t,&a),RealFixture{artifact:artifact.clone(),wait:true});
        s.start(a,&o,&g,r,101).unwrap();
        assert_eq!(s.tick(102,None).unwrap(),Progress::Interrupted);
        assert!(!artifact.exists());assert!(s.store.unresolved().is_empty());
        assert_eq!(s.store.remaining(),b(80,70));
    }

    // Cross-language build-lab fixture: use the same real child provider, the
    // existing durable reservation, and the exact binding returned by Hub.
    // No caller-provided command is executed. Explicit opt-in; never a live
    // worker provider or a substitute for actual device measurements.
    #[test]
    #[ignore = "explicit isolated Hub/Connect integration fixture"]
    fn export_connect_candidate(){
        use crate::hub_binding::HubBinding;
        use std::time::{Instant,Duration};
        let e=|name:&str|std::env::var(name).expect("integration fixture input");
        let dir=PathBuf::from(e("NI11_TEST_SPOOL"));
        let now=e("NI11_TEST_CHECKED").parse::<u64>().unwrap();
        let expires=e("NI11_TEST_EXPIRES").parse::<u64>().unwrap();
        let required=b(30,10);
        let binding=HubBinding{issue_id:e("NI11_TEST_ISSUE"),agent_id:e("NI11_TEST_AGENT"),
            lease_id:e("NI11_TEST_LEASE"),policy_revision:e("NI11_TEST_REVISION").parse().unwrap(),
            required,checked_at_ms:now,expires_at_ms:expires};
        let scope=Scope{mission:binding.issue_id.clone(),agent:binding.agent_id.clone(),
            node:"fixture-node".into(),lease:binding.lease_id.clone(),epoch:1,expires_at_ms:expires};
        let grant=AdmissionGrant{scope:scope.clone(),policy_revision:binding.policy_revision,
            required,owner_limit:b(100,100),allowed:true,expires_at_ms:expires};
        let a=Attempt{scope:scope.clone(),id:1,reservation:required};
        let sample=Some(Observation{availability:Availability::Available(100),observed_at_ms:now,expires_at_ms:expires});
        let resources=Resources{compute:sample,ai:sample};
        let w=DeviceWindow::new(scope.node.clone(),b(100,100),now,expires,10).unwrap();
        let mut store=DurableDevice::create(&dir,w).unwrap();store.register(scope,b(100,100),now).unwrap();
        let artifact=dir.join("fixture.out");
        let mut s=Supervisor::new(store,RealFixture{artifact:artifact.clone(),wait:false});
        assert_eq!(s.drive_bound(&a,resources,now,Some(&binding),Some(&grant),30_000).unwrap(),Progress::Running);
        let until=Instant::now()+Duration::from_secs(10);
        loop{match s.drive_bound(&a,resources,now+1,Some(&binding),Some(&grant),30_000).unwrap(){
            Progress::Running=>{assert!(Instant::now()<until);std::thread::sleep(Duration::from_millis(10));}
            Progress::Candidate(c)=>{assert_eq!(c.artifact_sha256,ABC_SHA256);break}
            other=>panic!("unexpected integration fixture progress: {:?}",other),
        }}
        assert_eq!(s.store().remaining(),b(70,90));drop(s);
        // Re-open committed state before exporting. Connect sees only the
        // actual worker's verified bytes and the durable candidate's digest.
        let store=DurableDevice::open(&dir).unwrap();
        let content=fs::read_to_string(&artifact).unwrap();
        assert_eq!(content,"abc");
        let origin=e("NI11_TEST_ORIGIN");let handle=e("NI11_TEST_HANDLE");
        let key="ni11-cross-language-001";
        let path=if std::env::var_os("NI11_TEST_DISPATCH").is_some(){
            // This fixture's local grant is synthetic. The real trusted OS
            // controller must source live local permission independently.
            let mut reads=0;
            let denied=store.dispatch_return(&binding.lease_id,&origin,&handle,key,&content,ABC_SHA256,30_000,|_|{
                reads+=1;let mut current=grant.clone();if reads==2{current.allowed=false;}
                Some((binding.clone(),current,now+2))
            },|_|panic!("revoked fixture permission reached Connect"));
            assert!(matches!(denied,Err(StoreError::ReturnDenied)));assert_eq!(reads,2);
            let mut checks=0;
            let (path,exit)=store.dispatch_return(&binding.lease_id,&origin,&handle,key,&content,ABC_SHA256,30_000,|_|{
                checks+=1;Some((binding.clone(),grant.clone(),now+3))
            },|path|{
                let installed=fs::canonicalize(e("NI11_TEST_NODE_BIN")).unwrap();
                let script=PathBuf::from(e("NI11_TEST_CONNECT_FILE"));
                let credential=PathBuf::from(e("NI11_TEST_CREDENTIAL_FILE"));
                use std::os::unix::fs::{MetadataExt,PermissionsExt};
                let m=fs::symlink_metadata(&installed).unwrap();
                // Hosted test image supplied mode 0777. Do not alter the
                // installation or weaken the production transport check.
                let runtime=if m.mode()&0o022!=0||m.nlink()!=1{
                    let p=dir.join("fixture-node-runtime");
                    assert!(!p.exists());
                    fs::copy(&installed,&p).unwrap();
                    fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();
                    println!("NI11_FIXTURE_RUNTIME_PRIVATE_COPY");
                    p
                }else{installed};
                let transport=crate::connect_transport::ConnectTransport::new(runtime,script,credential,handle.clone(),Duration::from_secs(30)).unwrap();
                let answer=transport.submit(path).unwrap();
                assert!(!answer.envelope.is_empty());
                (path.to_owned(),Some(answer.exit))
            }).unwrap();
            assert_eq!(checks,2);assert_eq!(exit,Some(3)); // intentional lost HTTP reply
            println!("NI11_GUARDED_DISPATCH_PASS");
            path
        }else{
            store.spool_return(&binding,&grant,&origin,&handle,key,&content,ABC_SHA256,now+2,30_000).unwrap()
        };
        assert!(path.is_file());
        println!("NI11_NATIVE_CANDIDATE={}",path.display());
    }

    #[test]fn repeated_assignment_trigger_drives_exact_worker_and_recovers_candidate_without_relaunch(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let binding=HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
            lease_id:a.scope.lease.clone(),policy_revision:o.policy_revision,required:o.required,
            checked_at_ms:100,expires_at_ms:1000};
        let mut provider=fake();provider.poll=0;
        let mut s=Supervisor::new(store(&t,&a),provider);
        assert!(matches!(s.drive_bound(&a,r,101,None,Some(&g),30),Err(RunError::Binding(_))));
        assert_eq!(s.provider.starts,0);
        assert_eq!(s.drive_bound(&a,r,101,Some(&binding),Some(&g),30).unwrap(),Progress::Running);
        let mut other=a.clone();other.id+=1;
        assert!(matches!(s.drive_bound(&other,r,102,None,None,30),Err(RunError::Busy)));
        assert_eq!(s.provider.stops,0);
        assert_eq!(s.drive_bound(&a,r,102,Some(&binding),Some(&g),30).unwrap(),Progress::Running);
        assert_eq!(s.provider.starts,1);
        s.provider.poll=1;
        let candidate=match s.drive_bound(&a,r,103,Some(&binding),Some(&g),30).unwrap(){
            Progress::Candidate(c)=>c,x=>panic!("unexpected {:?}",x)
        };
        assert_eq!(s.store.remaining(),b(80,70));drop(s);
        let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        assert_eq!(s.drive_bound(&a,r,104,None,None,30).unwrap(),Progress::Candidate(candidate));
        assert!(matches!(s.drive_bound(&other,r,104,Some(&binding),Some(&g),30),Err(RunError::RecoveryRequired)));
        assert_eq!(s.provider.starts,0);assert_eq!(s.store.remaining(),b(80,70));
    }
    #[test]fn transient_hold_never_polls_or_extends_and_revocation_stops(){
        for revoke in [true,false]{
            let t=Temp::new();let(a,o,g,r)=fixture();
            let binding=HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),lease_id:a.scope.lease.clone(),
                policy_revision:o.policy_revision,required:o.required,checked_at_ms:100,expires_at_ms:1000};
            let mut s=Supervisor::new(store(&t,&a),fake()); // poll would finish immediately
            assert!(s.hold_bound_unavailable(&a,101,Some(&g)).is_err());
            s.start_bound(a.clone(),&binding,&g,r,101,30).unwrap();
            assert_eq!(s.bound_deadline(&a),Some(900));
            assert_eq!(s.hold_bound_unavailable(&a,102,Some(&g)).unwrap(),Progress::Running);
            assert!(s.store.candidate(&a.scope.lease).unwrap().is_none());
            let mut extended=g.clone();extended.expires_at_ms=999;
            assert_eq!(s.hold_bound_unavailable(&a,899,Some(&extended)).unwrap(),Progress::Running);
            assert_eq!(s.bound_deadline(&a),Some(900));
            if revoke{extended.allowed=false;}
            assert_eq!(s.hold_bound_unavailable(&a,if revoke{899}else{900},Some(&extended)).unwrap(),Progress::Interrupted);
            assert_eq!(s.provider.starts,1);assert_eq!(s.provider.stops,1);
            assert!(s.store.candidate(&a.scope.lease).unwrap().is_none());
            assert!(s.store.unresolved().is_empty());assert_eq!(s.store.remaining(),b(80,70));
        }
    }
    #[test]fn bound_worker_checks_exact_fresh_hub_on_every_poll(){
        for case in 0..6 {
            let t=Temp::new();let(a,o,g,r)=fixture();
            let binding=HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
                lease_id:a.scope.lease.clone(),policy_revision:o.policy_revision,required:o.required,
                checked_at_ms:100,expires_at_ms:1000};
            let mut provider=fake();provider.poll=0;
            let mut s=Supervisor::new(store(&t,&a),provider);
            let mut bad=binding.clone();bad.agent_id.push('x');
            assert!(matches!(s.start_bound(a.clone(),&bad,&g,r,101,30),Err(RunError::Binding(_))));
            assert_eq!(s.provider.starts,0);
            s.start_bound(a.clone(),&binding,&g,r,101,30).unwrap();
            assert_eq!(s.tick_bound(102,Some(&binding),Some(&g),30).unwrap(),Progress::Running);
            let mut changed=binding.clone();let mut local=g.clone();
            let (now,bound)=match case{
                0=>(130,Some(&changed)),
                1=>{changed.lease_id.push('x');(103,Some(&changed))},
                2=>{changed.policy_revision+=1;(103,Some(&changed))},
                3=>{local.allowed=false;(103,Some(&changed))},
                4=>(103,None),
                _=>(103,Some(&changed)),
            };
            let got=if case==5{s.tick(now,Some(&local))}else{s.tick_bound(now,bound,Some(&local),30)};
            assert_eq!(got.unwrap(),Progress::Interrupted);
            assert_eq!(s.provider.starts,1);assert_eq!(s.provider.stops,1);
            assert!(s.store.unresolved().is_empty());assert_eq!(s.store.remaining(),b(80,70));
        }
    }
    #[test]fn disk_failure_never_calls_provider(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut s=Supervisor::new(store(&t,&a),fake());
        std::fs::OpenOptions::new().write(true).create_new(true).open(t.0.join("device.next")).unwrap();
        assert!(s.start(a,&o,&g,r,101).is_err());assert_eq!(s.provider.starts,0);
    }
    #[test]fn no_worker_on_denied_reservation(){
        let t=Temp::new();let(a,o,mut g,r)=fixture();let mut s=Supervisor::new(store(&t,&a),fake());
        g.allowed=false;assert!(s.start(a,&o,&g,r,101).is_err());assert_eq!(s.provider.starts,0);assert_eq!(s.store.remaining(),b(100,100));
    }
    #[test]fn exact_candidate_persisted_without_credit(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut s=Supervisor::new(store(&t,&a),fake());
        s.start(a.clone(),&o,&g,r,101).unwrap();
        assert!(matches!(s.start(a.clone(),&o,&g,r,101),Err(RunError::Busy)));
        let expected=Candidate{attempt:a,policy_revision:Some(1),artifact_sha256:[1;32]};
        assert_eq!(s.tick(102,Some(&g)).unwrap(),Progress::Candidate(expected.clone()));
        drop(s);assert_eq!(DurableDevice::open(&t.0).unwrap().candidate("l").unwrap(),Some(expected));
    }
    #[test]fn lost_grant_and_expiry_stop_not_publish(){
        for reason in 0..4{
            let t=Temp::new();let(a,o,mut g,r)=fixture();let mut s=Supervisor::new(store(&t,&a),fake());
            s.start(a,&o,&g,r,101).unwrap();
            let result=match reason{0=>s.tick(102,None),1=>{g.policy_revision+=1;s.tick(102,Some(&g))},
                2=>s.tick(900,Some(&g)),_=>s.tick(100,Some(&g))};
            assert_eq!(result.unwrap(),Progress::Interrupted);assert_eq!(s.provider.stops,1);
            assert_eq!(s.store.phase("l"),Some(Phase::Ready));assert_eq!(s.store.remaining(),b(80,70));
        }
    }
    #[test]fn ambiguous_launch_requires_exact_recovery(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut p=fake();p.mode=2;
        let mut s=Supervisor::new(store(&t,&a),p);
        assert!(matches!(s.start(a.clone(),&o,&g,r,101),Err(RunError::Uncertain)));
        assert!(matches!(s.start(a.clone(),&o,&g,r,102),Err(RunError::RecoveryRequired)));
        drop(s);let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        let mut wrong=a.clone();wrong.id=2;assert!(s.confirm_recovered_stop(&wrong).is_err());
        s.confirm_recovered_stop(&a).unwrap();assert_eq!(s.store.remaining(),b(80,70));
        assert!(s.start(a,&o,&g,r,102).is_err());assert_eq!(s.provider.starts,0);
    }
    #[test]fn uncertain_stop_blocks_until_same_handle_reaped(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut p=fake();p.stop_ok=false;
        let mut s=Supervisor::new(store(&t,&a),p);
        s.start(a.clone(),&o,&g,r,101).unwrap();
        assert!(matches!(s.tick(102,None),Err(RunError::Uncertain)));
        assert!(matches!(s.start(a.clone(),&o,&g,r,103),Err(RunError::RecoveryRequired)));
        assert!(matches!(s.confirm_recovered_stop(&a),Err(RunError::Busy)));
        s.provider.stop_ok=true;assert_eq!(s.cancel().unwrap(),Progress::Interrupted);
        assert_eq!(s.store.remaining(),b(80,70));assert!(s.store.unresolved().is_empty());
    }
    #[test]fn bound_drive_proven_not_started_is_interrupted_without_stalling_next_lease(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut p=fake();p.mode=1;
        let binding=|a:&Attempt|HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
            lease_id:a.scope.lease.clone(),policy_revision:o.policy_revision,required:o.required,
            checked_at_ms:100,expires_at_ms:1000};
        let mut s=Supervisor::new(store(&t,&a),p);
        assert_eq!(s.drive_bound(&a,r,101,Some(&binding(&a)),Some(&g),30).unwrap(),Progress::Interrupted);
        assert!(s.active.is_none()&&!s.blocked&&s.store.unresolved().is_empty());
        let starts=s.provider.starts;let left=s.store.remaining();
        // The same closed attempt can never debit or launch again: a repeat is terminal Interrupted.
        assert_eq!(s.drive_bound(&a,r,102,Some(&binding(&a)),Some(&g),30).unwrap(),Progress::Interrupted);
        assert_eq!(s.provider.starts,starts);assert_eq!(s.store.remaining(),left);
        // A later distinct lease on the same device still runs.
        s.provider.mode=0;
        let mut a2=a.clone();a2.scope.lease="l-2".into();a2.scope.mission="m-2".into();
        let mut g2=g.clone();g2.scope=a2.scope.clone();
        assert_eq!(s.drive_bound(&a2,r,103,Some(&binding(&a2)),Some(&g2),30).unwrap(),Progress::Running);
        assert_eq!(s.provider.starts,starts+1);
    }
    #[test]fn restarted_host_repeating_an_old_start_gets_terminal_interrupted_not_replay(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut p=fake();p.mode=1;
        let binding=|a:&Attempt|HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
            lease_id:a.scope.lease.clone(),policy_revision:o.policy_revision,required:o.required,
            checked_at_ms:100,expires_at_ms:1000};
        let mut s=Supervisor::new(store(&t,&a),p);
        assert_eq!(s.drive_bound(&a,r,101,Some(&binding(&a)),Some(&g),30).unwrap(),Progress::Interrupted);
        let left=s.store.remaining();drop(s);
        // host restart: new supervisor over the reopened durable store, provider that WOULD launch
        let mut s=Supervisor::new(DurableDevice::open(&t.0).unwrap(),fake());
        assert!(s.store.interrupted_attempt(&a)&&s.store.phase("l")==Some(Phase::Ready));
        assert_eq!(s.drive_bound(&a,r,102,Some(&binding(&a)),Some(&g),30).unwrap(),Progress::Interrupted);
        // identity is exact and checked without any live binding or grant
        assert_eq!(s.drive_bound(&a,r,103,None,None,30).unwrap(),Progress::Interrupted);
        assert_eq!(s.provider.starts,0);assert_eq!(s.store.remaining(),left);
        // changed scope, older/zero id and a different lease are NOT this attempt
        let mut moved=a.clone();moved.scope.epoch=2;
        let mut zero=a.clone();zero.id=0;
        let mut other=a.clone();other.scope.lease="l-2".into();
        assert!(!s.store.interrupted_attempt(&moved)&&!s.store.interrupted_attempt(&zero)&&!s.store.interrupted_attempt(&other));
        assert!(s.drive_bound(&moved,r,104,Some(&binding(&moved)),Some(&g),30).is_err());
        assert!(s.drive_bound(&zero,r,104,Some(&binding(&zero)),Some(&g),30).is_err());
        assert_eq!(s.provider.starts,0);assert_eq!(s.store.remaining(),left);
        // a later distinct lease on the same device still runs
        let mut a2=a.clone();a2.scope.lease="l-2".into();a2.scope.mission="m-2".into();
        let mut g2=g.clone();g2.scope=a2.scope.clone();
        assert_eq!(s.drive_bound(&a2,r,105,Some(&binding(&a2)),Some(&g2),30).unwrap(),Progress::Running);
    }
    #[test]fn never_started_ready_lease_is_not_a_stopped_attempt(){
        let t=Temp::new();let(a,_o,_g,_r)=fixture();let s=Supervisor::new(store(&t,&a),fake());
        assert_eq!(s.store.phase("l"),Some(Phase::Ready));
        assert!(!s.store.interrupted_attempt(&a));
        let mut next=a.clone();next.id=2;assert!(!s.store.interrupted_attempt(&next));
    }
    #[test]fn bound_drive_uncertain_start_stays_an_error_and_blocks(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut p=fake();p.mode=2;
        let binding=HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
            lease_id:a.scope.lease.clone(),policy_revision:o.policy_revision,required:o.required,
            checked_at_ms:100,expires_at_ms:1000};
        let mut s=Supervisor::new(store(&t,&a),p);
        assert!(matches!(s.drive_bound(&a,r,101,Some(&binding),Some(&g),30),Err(RunError::Uncertain)));
        assert!(matches!(s.drive_bound(&a,r,102,Some(&binding),Some(&g),30),Err(RunError::RecoveryRequired)));
    }
    #[test]fn proven_no_launch_still_charges_reservation(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut p=fake();p.mode=1;
        let mut s=Supervisor::new(store(&t,&a),p);
        assert!(matches!(s.start(a,&o,&g,r,101),Err(RunError::NotStarted)));
        assert!(s.store.unresolved().is_empty());assert_eq!(s.store.remaining(),b(80,70));
    }
}
