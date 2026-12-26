//! Single-process device allocation window for multiple authenticated leases.
//! It is not a distributed budget authority or a durable supervisor.
#[cfg(any(unix, windows, test))]
#[path = "device_snapshot.rs"]
mod snapshot;
/// The one daily CPU rule, shared by the Unix and the Windows device store.
#[cfg(any(unix, windows, test))]
#[path = "device_day.rs"]
pub mod day;
/// What a cut (power, an ended host) left behind, and how it ends.
#[cfg(any(windows,unix,test))]
#[path = "device_recovery.rs"]
pub mod recovery;
#[cfg(any(windows,test))]
#[path = "device_claim_step.rs"]
pub mod claim_step;
#[cfg(any(unix,windows,test))]
#[path = "return_journal.rs"]
mod return_journal;
/// Signed-result types shared by every platform's store and transport.
#[cfg(any(unix,windows,test))]
pub mod execution_proof{pub use super::return_journal::{CpuUsageClaim,CpuUsageEvidence,NodeExecutionProof};}
#[cfg(windows)]
#[path = "windows_snapshot.rs"]
mod windows_snapshot;
#[cfg(windows)]
#[path = "windows_acl.rs"]
mod windows_acl;
#[cfg(windows)]
#[path = "windows_credential.rs"]
pub mod windows_credential;
#[cfg(windows)]
#[path = "windows_owner_consent.rs"]
pub mod windows_owner_consent;
#[cfg(any(windows, test))]
#[path = "ed25519_seed.rs"]
pub(crate) mod ed25519_seed;
#[cfg(windows)]
#[path = "windows_key.rs"]
pub mod windows_key;
#[cfg(windows)]
#[path = "windows_cpu_device.rs"]
mod windows_cpu_device;
#[cfg(windows)]
#[path = "windows_fixed_image.rs"]
pub(crate) mod windows_fixed_image;
#[cfg(windows)]
#[path = "windows_runtime.rs"]
pub mod windows_runtime;
#[cfg(unix)]
#[path = "device_store.rs"]
pub mod store;
use std::collections::BTreeMap;
use crate::{Attempt, Budget, Candidate, Core, Deny, Phase, Scope};
use crate::admission::{AdmissionDeny, AdmissionGrant, MissionOffer, Resources, Dimension, Observation, Availability, JSON_SAFE_MAX};

#[cfg(any(unix,windows))]
use crate::admission::{ProfiledBudget,ProfiledResources};
// Identical CPU projection used by both OS stores; no second resource policy.
#[cfg(any(unix,windows))]
pub(super) fn cpu_projection(required:ProfiledBudget<'_>,owner:ProfiledBudget<'_>,
        observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,now:u64)->snapshot::Result<Resources>{
        use crate::admission::cpu_time_v1_inputs;
        use snapshot::StoreError;
        let (need,cap,observed,enforced)=cpu_time_v1_inputs(required,owner,observed,enforced,now)
            .map_err(|_|StoreError::Device(DeviceDeny::ClaimMismatch))?;
        let (Some(a),Some(b))=(observed.compute,enforced.compute)else{return Err(StoreError::Device(DeviceDeny::ClaimMismatch));};
        let (Availability::Available(x),Availability::Available(y))=(a.availability,b.availability)
            else{return Err(StoreError::Device(DeviceDeny::ClaimMismatch));};
        let n=x.min(y).min(cap.compute_units);
        if need.compute_units>n{return Err(StoreError::Device(DeviceDeny::Capacity(Dimension::Compute)));}
        Ok(Resources{compute:Some(Observation{availability:Availability::Available(n),
            observed_at_ms:a.observed_at_ms.min(b.observed_at_ms),expires_at_ms:a.expires_at_ms.min(b.expires_at_ms)}),ai:None})
    }
/// One more lease slot for a new locally admissible unit, on the SAME rule
/// for every store: slots are never deleted and the existing snapshot byte
/// limit is the real storage guard (scope strings are <= 256 bytes each).
#[cfg(any(unix,windows))]
pub(super) fn one_more_lease_slot(encoded_len:usize,max_leases:usize)->snapshot::Result<usize>{
    if encoded_len.checked_add(4096).is_none_or(|n|n>snapshot::MAX_BYTES){
        return Err(snapshot::StoreError::Device(DeviceDeny::LeaseLimit));
    }
    max_leases.checked_add(1).ok_or(snapshot::StoreError::Device(DeviceDeny::LeaseLimit))
}
/// Retain the last trusted sample and its unspent ceiling. A newer sample
/// can narrow this window but cannot refill capacity without reconciliation.
#[derive(Default)]
struct Sample { last: Option<Observation>, remaining: Option<u64> }
impl Sample {
    fn validated(&self,offered:Option<Observation>,now:u64)->Option<Observation>{
        let o=offered?;
        if !o.valid_at(now){return None;}
        if let Some(last)=self.last{
            if o.observed_at_ms<last.observed_at_ms||(o.observed_at_ms==last.observed_at_ms&&o!=last){return None;}
        }
        Some(o)
    }
    fn unspent(&self,n:u64)->u64{self.remaining.map_or(n,|old|old.min(n))}
    // Advisory only. Do not alter last/remaining on discovery.
    fn preview(&self,offered:Option<Observation>,now:u64)->u64{
        match self.validated(offered,now){
            Some(Observation{availability:Availability::Available(n),..})=>self.unspent(n),
            _=>0,
        }
    }
    fn observe(&mut self, offered: Option<Observation>, need: u64, now:u64,
        dim:Dimension) -> Result<Option<Observation>,DeviceDeny> {
        if need==0{return Ok(None)}
        let unknown=DeviceDeny::Admission(AdmissionDeny::Unknown(dim));
        let o=self.validated(offered,now).ok_or(unknown)?;
        self.last=Some(o);
        match o.availability {
            Availability::Available(n)=>{
                let cap=self.unspent(n);
                self.remaining=Some(cap);
                Ok(Some(Observation{availability:Availability::Available(cap),..o}))
            },
            _=>Ok(Some(o)),
        }
    }
    fn charge(&mut self,n:u64){if n!=0{self.remaining=self.remaining.map(|v|v-n);}}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceDeny {
    InvalidAllocation, WrongDevice, WindowExpired, ClockRegression,
    LeaseExists, LeaseLimit, UnknownLease, Capacity(Dimension), ClaimHeld, ClaimMismatch,
    Admission(AdmissionDeny), Core(Deny),
}
/// One pre-remote-claim hold for the existing serial resident slot.
/// The trusted host derives key from its stable local task/claim intent.
/// This is not a Hub lease, execution grant, charge or reward.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ClaimHold{
    pub key:String,pub mission:String,pub agent:String,pub policy_revision:u64,pub required:Budget,
}
impl ClaimHold{
    /// Same strict receipt identity relation as the owner OS ledger.
    /// A matching suffix is not itself authentication: caller still
    /// supplies the verified task receipt, exact Hub binding and grant.
    fn matches_mission(&self,received:&str)->bool{
        if received==self.mission{return true;}
        let Some(suffix)=received.strip_prefix(self.mission.as_str()).and_then(|s|s.strip_prefix(':'))else{return false;};
        (8..=64).contains(&suffix.len())&&suffix.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&
            suffix==self.agent.strip_prefix("agt_").unwrap_or(self.agent.as_str())
    }
    fn valid(&self)->bool{
        [&self.key,&self.mission,&self.agent].iter().all(|s|!s.trim().is_empty()&&s.len()<=256&&
            !s.chars().any(char::is_control))&&self.policy_revision>0&&self.policy_revision<=JSON_SAFE_MAX&&
            (self.required.compute_units>0||self.required.ai_tokens>0)&&
            self.required.compute_units<=JSON_SAFE_MAX&&self.required.ai_tokens<=JSON_SAFE_MAX
    }
}
/// Owner-approved cumulative allocation for one device window. One exclusive
/// trusted supervisor owns this value. Never recreate it to retry a denial.
/// All admitted budget is charged conservatively, including failures.
pub struct DeviceWindow {
    node: String,
    starts_at_ms: u64,
    expires_at_ms: u64,
    last_now_ms: u64,
    remaining: Budget,
    max_leases: usize,
    leases: BTreeMap<String, Core>,
    compute_sample: Sample,
    ai_sample: Sample,
    claim_hold:Option<ClaimHold>,
}
impl DeviceWindow {
    pub fn new(node: String, allocation: Budget, starts_at_ms: u64,
        expires_at_ms: u64, max_leases: usize) -> Result<Self,DeviceDeny> {
        if node.is_empty() || node.len()>256 || max_leases==0 ||
            starts_at_ms>=expires_at_ms ||
            (allocation.compute_units==0 && allocation.ai_tokens==0) ||
            allocation.compute_units>JSON_SAFE_MAX || allocation.ai_tokens>JSON_SAFE_MAX {
            return Err(DeviceDeny::InvalidAllocation);
        }
        Ok(Self{node,starts_at_ms,expires_at_ms,last_now_ms:starts_at_ms,
            remaining:allocation,max_leases,leases:BTreeMap::new(),
            compute_sample:Sample::default(),ai_sample:Sample::default(),claim_hold:None})
    }
    pub fn node_id(&self)->&str{&self.node}
    pub fn remaining(&self)->Budget {self.remaining}
    /// Match new work against the same unspent ceilings final admission uses.
    /// No reservation, observation mutation, clock advancement or permission.
    /// Return a budget, NOT rewritten observations: those would conflict
    /// with the original immutable sample when final admission rechecks it.
    pub fn preview_budget(&self,observed:Resources,now:u64)->Result<Budget,DeviceDeny>{
        if now<self.starts_at_ms||now<self.last_now_ms{return Err(DeviceDeny::ClockRegression);}
        if now>=self.expires_at_ms{return Err(DeviceDeny::WindowExpired);}
        if self.claim_hold.is_some(){return Ok(Budget{compute_units:0,ai_tokens:0});}
        Ok(Budget{compute_units:self.remaining.compute_units.min(self.compute_sample.preview(observed.compute,now)),
            ai_tokens:self.remaining.ai_tokens.min(self.ai_sample.preview(observed.ai,now))})
    }
    pub fn pending_claim(&self)->Option<&ClaimHold>{self.claim_hold.as_ref()}
    /// Reserve the existing single local slot before remote mutation.
    /// No spend yet; all unrelated admissions are fenced. Persist this
    /// transition before issuing any remote claim. Never expire it by time.
    pub fn hold_claim(&mut self,h:ClaimHold,observed:Resources,now:u64)->Result<(),DeviceDeny>{
        self.time(now)?;
        if self.claim_hold.is_some()||self.leases.values().any(|c|c.active.is_some()){return Err(DeviceDeny::ClaimHeld);}
        if !h.valid(){return Err(DeviceDeny::ClaimMismatch);}
        if self.leases.len()>=self.max_leases{return Err(DeviceDeny::LeaseLimit);}
        let cap=self.preview_budget(observed,now)?;
        if h.required.compute_units>cap.compute_units{return Err(DeviceDeny::Capacity(Dimension::Compute));}
        if h.required.ai_tokens>cap.ai_tokens{return Err(DeviceDeny::Capacity(Dimension::Ai));}
        // Preserve the trusted observation watermark through crash and
        // later admission, without charging the budget a second time.
        self.compute_sample.observe(observed.compute,h.required.compute_units,now,Dimension::Compute)?;
        self.ai_sample.observe(observed.ai,h.required.ai_tokens,now,Dimension::Ai)?;
        self.claim_hold=Some(h);Ok(())
    }
    /// Trusted adapter ONLY after exact proof no remote lease was acquired
    /// or the acquired lease was terminally released without starting.
    /// Unknown, timeout and mere expiry are not such proof. This releases
    /// an unspent hold, never refunds a started attempt.
    pub fn release_proven_unstarted_claim(&mut self,key:&str,now:u64)->Result<(),DeviceDeny>{
        if now==0||now>JSON_SAFE_MAX||now<self.last_now_ms{return Err(DeviceDeny::ClockRegression);}
        if self.claim_hold.as_ref().is_none_or(|h|h.key!=key){return Err(DeviceDeny::ClaimMismatch);}
        self.last_now_ms=now;self.claim_hold=None;Ok(())
    }
    /// Trusted adapter supplies exact authenticated lease receipt and fresh
    /// grant for the held task. Transfer the hold to the original admission
    /// operation in one durable transition, with no double charge.
    pub fn begin_held_claim(&mut self,key:&str,a:Attempt,cap:Budget,o:&MissionOffer,g:&AdmissionGrant,
        observed:Resources,now:u64)->Result<(),DeviceDeny>{
        self.time(now)?;
        let h=self.claim_hold.as_ref().ok_or(DeviceDeny::ClaimMismatch)?;
        if h.key!=key||!h.matches_mission(&a.scope.mission)||h.agent!=a.scope.agent||
            a.scope.node!=self.node||a.id!=1||h.policy_revision!=o.policy_revision||
            h.required!=a.reservation||h.required!=o.required||self.leases.contains_key(&a.scope.lease){
            return Err(DeviceDeny::ClaimMismatch);
        }
        let h=self.claim_hold.take().unwrap();
        let lease=a.scope.lease.clone();
        if let Err(e)=self.register(a.scope.clone(),cap,now){
            self.claim_hold=Some(h);return Err(e);
        }
        match self.begin(a,o,g,observed,now){
            Ok(())=>Ok(()),
            Err(e)=>{self.leases.remove(&lease);self.claim_hold=Some(h);Err(e)}
        }
    }
    pub fn lease_count(&self)->usize {self.leases.len()}
    pub fn phase(&self,lease:&str)->Option<Phase>{self.leases.get(lease).map(Core::phase)}
    /// Exact already-stopped attempt of a registered lease (see Core::interrupted_attempt).
    pub fn interrupted_attempt(&self,a:&Attempt)->bool{self.leases.get(&a.scope.lease).is_some_and(|c|c.interrupted_attempt(a))}
    fn time(&mut self,now:u64)->Result<(),DeviceDeny>{
        if now<self.starts_at_ms || now<self.last_now_ms{return Err(DeviceDeny::ClockRegression)}
        self.last_now_ms=now;
        if now>=self.expires_at_ms{return Err(DeviceDeny::WindowExpired)}
        Ok(())
    }
    /// Only trusted adapter supplies an authenticated lease and cumulative cap.
    /// Retain lease tombstones for the window; no reset by re-registration.
    pub fn register(&mut self,scope:Scope,cap:Budget,now:u64)->Result<(),DeviceDeny>{
        self.time(now)?;
        if self.claim_hold.is_some(){return Err(DeviceDeny::ClaimHeld);}
        if scope.node!=self.node{return Err(DeviceDeny::WrongDevice)}
        if scope.expires_at_ms<=now{return Err(DeviceDeny::Core(Deny::Expired))}
        if self.leases.contains_key(&scope.lease){return Err(DeviceDeny::LeaseExists)}
        if self.leases.len()>=self.max_leases{return Err(DeviceDeny::LeaseLimit)}
        if cap.compute_units>JSON_SAFE_MAX||cap.ai_tokens>JSON_SAFE_MAX {
            return Err(DeviceDeny::InvalidAllocation)
        }
        let id=scope.lease.clone();
        let core=Core::new(scope,cap).map_err(DeviceDeny::Core)?;
        self.leases.insert(id,core);Ok(())
    }
    /// One exclusive mutable operation across all registered leases: no check-
    /// then-reserve race. Core validates fresh local observations, exact grant,
    /// replay and per-lease cap. Only successful admission charges device cap.
    pub fn begin(&mut self,attempt:Attempt,offer:&MissionOffer,grant:&AdmissionGrant,
        observed:Resources,now:u64)->Result<(),DeviceDeny>{
        self.time(now)?;
        if self.claim_hold.is_some(){return Err(DeviceDeny::ClaimHeld);}
        if attempt.scope.node!=self.node{return Err(DeviceDeny::WrongDevice)}
        let core=self.leases.get_mut(&attempt.scope.lease).ok_or(DeviceDeny::UnknownLease)?;
        let b=attempt.reservation;
        if b.compute_units>self.remaining.compute_units{return Err(DeviceDeny::Capacity(Dimension::Compute))}
        if b.ai_tokens>self.remaining.ai_tokens{return Err(DeviceDeny::Capacity(Dimension::Ai))}
        // Even a valid shared allocation is not proof of present availability.
        // Repeated or refreshed samples cannot resurrect prior reservations.
        let observed=Resources{
            compute:self.compute_sample.observe(observed.compute,b.compute_units,now,Dimension::Compute)?,
            ai:self.ai_sample.observe(observed.ai,b.ai_tokens,now,Dimension::Ai)?,
        };
        core.begin_discovered(attempt,offer,grant,observed,now).map_err(DeviceDeny::Admission)?;
        self.compute_sample.charge(b.compute_units);self.ai_sample.charge(b.ai_tokens);
        self.remaining.compute_units-=b.compute_units;
        self.remaining.ai_tokens-=b.ai_tokens;
        Ok(())
    }
    pub fn finish(&mut self,attempt:&Attempt,digest:[u8;32],now:u64)->Result<Candidate,DeviceDeny>{
        self.time(now)?;
        self.leases.get_mut(&attempt.scope.lease).ok_or(DeviceDeny::UnknownLease)?
            .finish(attempt,digest,now).map_err(DeviceDeny::Core)
    }
    /// A REVISE came back: reopen the lease for the author's next attempt (exact returned candidate; see Core::reopen_for_revision). No refund.
    pub fn reopen_for_revision(&mut self,c:&Candidate,now:u64)->Result<(),DeviceDeny>{
        self.time(now)?;
        if self.claim_hold.is_some(){return Err(DeviceDeny::ClaimHeld);}
        self.leases.get_mut(&c.attempt.scope.lease).ok_or(DeviceDeny::UnknownLease)?
            .reopen_for_revision(c,now).map_err(DeviceDeny::Core)
    }
    /// Call after confirmed worker exit only; no refund or new budget.
    pub fn interrupted(&mut self,attempt:&Attempt)->Result<(),DeviceDeny>{
        self.leases.get_mut(&attempt.scope.lease).ok_or(DeviceDeny::UnknownLease)?
            .interrupted(attempt).map_err(DeviceDeny::Core)
    }
    /// The Hub took this lease back (its own answer), and the unit under it is
    /// proven stopped: it fences no new claim any longer. Nothing is refunded.
    pub fn lease_given_back(&mut self,lease:&str,now:u64)->Result<(),DeviceDeny>{
        if now==0||now<self.last_now_ms{return Err(DeviceDeny::ClockRegression);}
        let c=self.leases.get_mut(lease).ok_or(DeviceDeny::UnknownLease)?;
        if c.phase!=Phase::Ready||c.last_id==0||c.active.is_some()||c.candidate.is_some(){return Err(DeviceDeny::ClaimMismatch);}
        c.scope.expires_at_ms=c.scope.expires_at_ms.min(now);
        self.last_now_ms=now;Ok(())
    }
    /// Stop/reap the actual worker in the supervisor; this fences admission
    /// and completion only. No budget is restored on revoke.
    pub fn revoke(&mut self,lease:&str)->Result<(),DeviceDeny>{
        self.leases.get_mut(lease).ok_or(DeviceDeny::UnknownLease)?.revoke();Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn a_lease_given_back_fences_nothing_and_refunds_nothing(){
        let mut w=DeviceWindow::new("n".into(),Budget{compute_units:100,ai_tokens:0},100,9_000,9).unwrap();
        let scope=Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),lease:"l".into(),epoch:1,expires_at_ms:5_000};
        let a=Attempt{scope:scope.clone(),id:1,reservation:Budget{compute_units:20,ai_tokens:0}};
        let mut c=Core::new(scope,a.reservation).unwrap();c.last_id=1;c.active=Some(a);c.phase=Phase::Running;
        w.leases.insert("l".into(),c);
        assert!(w.lease_given_back("l",200).is_err(),"its unit still runs");
        let c=w.leases.get_mut("l").unwrap();c.active=None;c.phase=Phase::Ready;let left=w.remaining();
        assert!(w.lease_given_back("other",200).is_err()&&w.lease_given_back("l",0).is_err());
        w.lease_given_back("l",200).unwrap();
        assert_eq!((w.leases["l"].scope.expires_at_ms,w.remaining(),w.last_now_ms),(200,left,200));
        assert!(w.lease_given_back("l",199).is_err(),"a clock that went back");
    }
    fn b(c:u64,a:u64)->Budget{Budget{compute_units:c,ai_tokens:a}}
    fn window(cap:Budget,max:usize)->DeviceWindow {
        DeviceWindow::new("node".into(),cap,100,1000,max).unwrap()
    }
    fn fixture(i:u64,need:Budget)->(Attempt,MissionOffer,AdmissionGrant,Resources){
        let scope=Scope{mission:format!("m-{i}"),agent:format!("a-{i}"),node:"node".into(),
            lease:format!("l-{i}"),epoch:1,expires_at_ms:2000};
        let obs=Some(Observation{availability:Availability::Available(10000),
            observed_at_ms:100,expires_at_ms:2000});
        (Attempt{scope:scope.clone(),id:1,reservation:need},
        MissionOffer{mission:scope.mission.clone(),policy_revision:1,open:true,required:need},
        AdmissionGrant{scope,policy_revision:1,required:need,owner_limit:b(10000,10000),
            allowed:true,expires_at_ms:1500},Resources{compute:obs,ai:obs})
    }
    #[test] fn two_leases_cannot_double_spend_same_device_budget(){
        let mut w=window(b(60,10),2);
        let (a,o,g,r)=fixture(1,b(20,8));let (a2,o2,g2,r2)=fixture(2,b(20,8));
        w.register(a.scope.clone(),b(100,100),100).unwrap();
        w.register(a2.scope.clone(),b(100,100),100).unwrap();
        w.begin(a.clone(),&o,&g,r,101).unwrap();
        assert_eq!(w.begin(a2,&o2,&g2,r2,102),Err(DeviceDeny::Capacity(Dimension::Ai)));
        assert_eq!(w.remaining(),b(40,2));assert_eq!(w.phase("l-2"),Some(Phase::Ready));
        w.finish(&a,[7;32],103).unwrap();assert_eq!(w.remaining(),b(40,2));
    }
    #[test] fn denied_grant_and_wrong_scope_charge_nothing(){
        let mut w=window(b(100,100),1);let (mut a,o,mut g,r)=fixture(1,b(10,10));
        w.register(a.scope.clone(),b(100,100),100).unwrap();g.allowed=false;
        assert_eq!(w.begin(a.clone(),&o,&g,r,101),Err(DeviceDeny::Admission(AdmissionDeny::OwnerPermission)));
        g.allowed=true;a.scope.agent.push('x');
        assert_eq!(w.begin(a,&o,&g,r,102),Err(DeviceDeny::Admission(AdmissionDeny::StaleGrant)));
        assert_eq!(w.remaining(),b(100,100));
    }
    #[test] fn interruption_revocation_and_duplicate_lease_never_refill(){
        let mut w=window(b(100,100),1);let (mut a,o,g,r)=fixture(1,b(30,30));
        w.register(a.scope.clone(),b(100,100),100).unwrap();
        w.begin(a.clone(),&o,&g,r,101).unwrap();w.interrupted(&a).unwrap();
        a.id=2;w.begin(a.clone(),&o,&g,r,102).unwrap();w.revoke("l-1").unwrap();
        assert_eq!(w.finish(&a,[1;32],103),Err(DeviceDeny::Core(Deny::Revoked)));
        assert_eq!(w.register(a.scope.clone(),b(100,100),103),Err(DeviceDeny::LeaseExists));
        assert_eq!(w.remaining(),b(40,40));
        assert_eq!(w.register(fixture(2,b(1,1)).0.scope,b(1,1),104),Err(DeviceDeny::LeaseLimit));
    }
    #[test] fn window_fences_time_and_node(){
        let mut w=window(b(100,100),1);let (mut a,o,g,r)=fixture(1,b(1,1));
        a.scope.node="other".into();
        assert_eq!(w.register(a.scope.clone(),b(100,100),100),Err(DeviceDeny::WrongDevice));
        a.scope.node="node".into();w.register(a.scope.clone(),b(100,100),110).unwrap();
        assert_eq!(w.begin(a.clone(),&o,&g,r,109),Err(DeviceDeny::ClockRegression));
        assert_eq!(w.begin(a,&o,&g,r,1000),Err(DeviceDeny::WindowExpired));
        assert_eq!(w.remaining(),b(100,100));
    }
    #[test] fn identical_observation_cannot_be_spent_twice(){
        let mut w=window(b(100,100),3);
        let (a,o,g,mut r)=fixture(1,b(8,8));let (a2,o2,g2,_)=fixture(2,b(8,8));
        r.ai.as_mut().unwrap().availability=Availability::Available(10);
        w.register(a.scope.clone(),b(100,100),100).unwrap();
        w.register(a2.scope.clone(),b(100,100),100).unwrap();
        w.begin(a,&o,&g,r,101).unwrap();
        assert_eq!(w.begin(a2.clone(),&o2,&g2,r,102),Err(DeviceDeny::Admission(AdmissionDeny::Insufficient(Dimension::Ai))));
        r.ai.as_mut().unwrap().observed_at_ms=102;
        r.ai.as_mut().unwrap().availability=Availability::Available(100);
        assert_eq!(w.begin(a2,&o2,&g2,r,103),Err(DeviceDeny::Admission(AdmissionDeny::Insufficient(Dimension::Ai))));
        assert_eq!(w.remaining(),b(92,92));
    }
    #[test] fn selection_preview_preserves_cumulative_sample_and_original_observation(){
        let mut w=window(b(100,100),3);
        let (a,o,g,mut r)=fixture(1,b(8,8));
        let (a2,o2,g2,_)=fixture(2,b(1,1));
        r.compute.as_mut().unwrap().availability=Availability::Available(10);
        r.ai.as_mut().unwrap().availability=Availability::Available(8);
        assert_eq!(w.preview_budget(r,100),Ok(b(10,8)));
        w.register(a.scope.clone(),b(100,100),100).unwrap();
        w.register(a2.scope.clone(),b(100,100),100).unwrap();
        w.begin(a,&o,&g,r,101).unwrap();
        assert_eq!(w.preview_budget(r,102),Ok(b(2,0)));
        let mut newer=r;
        newer.compute.as_mut().unwrap().observed_at_ms=102;
        newer.compute.as_mut().unwrap().availability=Availability::Available(99);
        assert_eq!(w.preview_budget(newer,102),Ok(b(2,0)));
        let mut conflict=r;
        conflict.compute.as_mut().unwrap().availability=Availability::Available(1);
        assert_eq!(w.preview_budget(conflict,102),Ok(b(0,0)));
        let mut expired=r;expired.compute.as_mut().unwrap().expires_at_ms=102;
        assert_eq!(w.preview_budget(expired,102),Ok(b(0,0)));
        // Preview did not advance time, narrow, reserve or alter the sample.
        assert_eq!(w.remaining(),b(92,92));
        assert_eq!(w.preview_budget(r,101),Ok(b(2,0)));
        assert_eq!(w.preview_budget(r,100),Err(DeviceDeny::ClockRegression));
        assert_eq!(w.preview_budget(r,1000),Err(DeviceDeny::WindowExpired));
        assert_eq!(w.begin(a2,&o2,&g2,r,102),Err(DeviceDeny::Admission(AdmissionDeny::Insufficient(Dimension::Ai))));
    }
    #[test] fn conflicting_and_regressing_samples_fail_closed(){
        let mut w=window(b(100,100),3);
        let (a,o,g,mut r)=fixture(1,b(1,1));let (a2,o2,g2,_)=fixture(2,b(1,1));
        w.register(a.scope.clone(),b(100,100),100).unwrap();
        w.register(a2.scope.clone(),b(100,100),100).unwrap();
        r.ai.as_mut().unwrap().observed_at_ms=101;
        w.begin(a,&o,&g,r,101).unwrap();
        r.ai.as_mut().unwrap().availability=Availability::Available(99);
        assert_eq!(w.begin(a2.clone(),&o2,&g2,r,102),Err(DeviceDeny::Admission(AdmissionDeny::Unknown(Dimension::Ai))));
        r.ai.as_mut().unwrap().observed_at_ms=100;
        assert_eq!(w.begin(a2,&o2,&g2,r,103),Err(DeviceDeny::Admission(AdmissionDeny::Unknown(Dimension::Ai))));
        assert_eq!(w.remaining(),b(99,99));
    }
    #[test] fn invalid_sample_cannot_be_masked_by_remaining_ceiling(){
        let mut w=window(b(100,100),2);
        let(a,o,g,mut r)=fixture(1,b(1,1));
        let(a2,o2,g2,_)=fixture(2,b(1,1));
        w.register(a.scope.clone(),b(100,100),100).unwrap();
        w.register(a2.scope.clone(),b(100,100),100).unwrap();
        w.begin(a,&o,&g,r,101).unwrap();
        let valid=r.ai.unwrap();
        r.ai=Some(Observation{availability:Availability::Available(JSON_SAFE_MAX+1),
            observed_at_ms:102,..valid});
        assert_eq!(w.begin(a2.clone(),&o2,&g2,r,102),
            Err(DeviceDeny::Admission(AdmissionDeny::Unknown(Dimension::Ai))));
        assert_eq!(w.remaining(),b(99,99));
        assert_eq!(w.phase("l-2"),Some(Phase::Ready));
        r.ai=Some(Observation{observed_at_ms:102,..valid});
        w.begin(a2,&o2,&g2,r,103).unwrap();
        assert_eq!(w.remaining(),b(98,98));
    }
    #[test] fn thousand_leases_share_bounded_budget(){
        let mut w=window(b(700,1100),1000);let mut admitted=0;
        for i in 0..1000{
            let (a,o,g,r)=fixture(i,b(2,3));
            w.register(a.scope.clone(),b(2,3),100).unwrap();
            if w.begin(a,&o,&g,r,100).is_ok(){admitted+=1;}
        }
        assert_eq!(admitted,350);assert_eq!(w.remaining(),b(0,50));
        assert_eq!(w.lease_count(),1000);
    }
}
