//! Single-process device allocation window for multiple authenticated leases.
//! It is not a distributed budget authority or a durable supervisor.
use std::collections::BTreeMap;
use crate::{Attempt, Budget, Candidate, Core, Deny, Phase, Scope};
use crate::admission::{AdmissionDeny, AdmissionGrant, MissionOffer, Resources, Dimension, JSON_SAFE_MAX};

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
            remaining:allocation,max_leases,leases:BTreeMap::new()})
    }
    pub fn remaining(&self)->Budget {self.remaining}
    pub fn lease_count(&self)->usize {self.leases.len()}
    pub fn phase(&self,lease:&str)->Option<Phase>{self.leases.get(lease).map(Core::phase)}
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
        core.begin_discovered(attempt,offer,grant,observed,now).map_err(DeviceDeny::Admission)?;
        self.remaining.compute_units-=b.compute_units;
        self.remaining.ai_tokens-=b.ai_tokens;
        Ok(())
    }
    pub fn finish(&mut self,attempt:&Attempt,digest:[u8;32],now:u64)->Result<Candidate,DeviceDeny>{
        self.time(now)?;
        self.leases.get_mut(&attempt.scope.lease).ok_or(DeviceDeny::UnknownLease)?
            .finish(attempt,digest,now).map_err(DeviceDeny::Core)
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
    use crate::admission::{Observation,Availability};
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
