//! Single-process device allocation window for multiple authenticated leases.
//! It is not a distributed budget authority or a durable supervisor.
#[cfg(unix)]
#[path = "device_store.rs"]
pub mod store;
use std::collections::BTreeMap;
use crate::{Attempt, Budget, Candidate, Core, Deny, Phase, Scope};
use crate::admission::{AdmissionDeny, AdmissionGrant, MissionOffer, Resources, Dimension, Observation, Availability, JSON_SAFE_MAX};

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
    LeaseExists, LeaseLimit, UnknownLease, Capacity(Dimension),
    Admission(AdmissionDeny), Core(Deny),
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
            compute_sample:Sample::default(),ai_sample:Sample::default()})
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
        Ok(Budget{compute_units:self.remaining.compute_units.min(self.compute_sample.preview(observed.compute,now)),
            ai_tokens:self.remaining.ai_tokens.min(self.ai_sample.preview(observed.ai,now))})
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
        self.leases.get_mut(&c.attempt.scope.lease).ok_or(DeviceDeny::UnknownLease)?
            .reopen_for_revision(c,now).map_err(DeviceDeny::Core)
    }
    /// Call after confirmed worker exit only; no refund or new budget.
    pub fn interrupted(&mut self,attempt:&Attempt)->Result<(),DeviceDeny>{
        self.leases.get_mut(&attempt.scope.lease).ok_or(DeviceDeny::UnknownLease)?
            .interrupted(attempt).map_err(DeviceDeny::Core)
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
