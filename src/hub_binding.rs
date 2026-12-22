//! Maps a fresh authenticated Hub current-lease response into the existing
//! local admission path. This type is NOT proof of authentication; only the
//! trusted Connect adapter may construct it from a validated response.
use crate::{Budget,Candidate,Scope};
use crate::admission::{AdmissionGrant,MissionOffer,JSON_SAFE_MAX};
/// Largest amount the Hub's clock may run ahead of (or behind) this device's
/// clock when Hub timestamps are compared with local time. One value for
/// enrollment and for work. Enrollment -109 on 2026-12-12 and execution -43 on
/// 2026-12-22 were both a device a fraction of a second behind the Hub.
pub const HUB_CLOCK_AHEAD_MS:u64=120_000;

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct HubBinding {
    pub issue_id:String, pub agent_id:String, pub lease_id:String,
    pub policy_revision:u64, pub required:Budget,
    pub checked_at_ms:u64, pub expires_at_ms:u64,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BindingDeny{Stale,Scope,Policy,Resource,LocalPermission,Artifact}
impl HubBinding {
    /// The adapter sets a bounded freshness tolerance. `checked_at_ms` is the
    /// Hub's clock and `now` is this device's: a reply that just arrived can
    /// carry a later time. That is fresh within the bound, not stale; without
    /// it a device behind the Hub claims work that it can never start.
    fn check(&self,scope:&Scope,revision:u64,required:Budget,now:u64,max_age_ms:u64)->Result<(),BindingDeny>{
        if max_age_ms==0||max_age_ms>60_000||self.checked_at_ms>now.saturating_add(HUB_CLOCK_AHEAD_MS)||
            now.saturating_sub(self.checked_at_ms)>=max_age_ms||self.expires_at_ms<=now||
            self.expires_at_ms<=self.checked_at_ms||scope.expires_at_ms<=now||
            scope.expires_at_ms>self.expires_at_ms{return Err(BindingDeny::Stale)}
        if self.issue_id!=scope.mission||self.agent_id!=scope.agent||self.lease_id!=scope.lease||
            scope.node.is_empty()||scope.epoch==0{return Err(BindingDeny::Scope)}
        if revision==0||revision>JSON_SAFE_MAX||self.policy_revision!=revision{return Err(BindingDeny::Policy)}
        if required!=self.required||required.compute_units>JSON_SAFE_MAX||required.ai_tokens>JSON_SAFE_MAX||
            (required.compute_units==0&&required.ai_tokens==0){return Err(BindingDeny::Resource)}
        Ok(())
    }
    /// Local permission remains independent. Never derives node identity,
    /// epoch, owner cap, or budget from an untrusted Hub listing.
    pub fn admission(&self,local:&AdmissionGrant,now:u64,max_age_ms:u64)->Result<(MissionOffer,AdmissionGrant),BindingDeny>{
        self.check(&local.scope,local.policy_revision,local.required,now,max_age_ms)?;
        if !local.allowed||local.expires_at_ms<=now||local.expires_at_ms>local.scope.expires_at_ms||
            local.owner_limit.compute_units<local.required.compute_units||
            local.owner_limit.ai_tokens<local.required.ai_tokens{return Err(BindingDeny::LocalPermission)}
        Ok((MissionOffer{mission:self.issue_id.clone(),policy_revision:self.policy_revision,open:true,required:self.required},local.clone()))
    }
    /// Shape for existing review.submit + execution_return. No publication,
    /// credential creation or acceptance. The adapter must use exact normalized
    /// text, verified digest, and stable retry identity; Hub hashes again.
    /// A stale candidate must not be relabeled as work under a new revision.
    pub fn prepare_return(&self,candidate:&Candidate,local:&AdmissionGrant,verified_digest:[u8;32],now:u64,max_age_ms:u64)
        ->Result<ExecutionReturn,BindingDeny>{
        let revision=candidate.policy_revision.ok_or(BindingDeny::Policy)?;
        let a=&candidate.attempt;
        self.check(&a.scope,revision,a.reservation,now,max_age_ms)?;
        if local.scope!=a.scope||local.policy_revision!=revision||local.required!=a.reservation{return Err(BindingDeny::LocalPermission)}
        self.admission(local,now,max_age_ms)?;
        if verified_digest==[0;32]||verified_digest!=candidate.artifact_sha256{return Err(BindingDeny::Artifact)}
        Ok(ExecutionReturn{issue_id:self.issue_id.clone(),criteria_revision:revision,
            lease_id:self.lease_id.clone(),artifact_sha256:verified_digest})
    }
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExecutionReturn{pub issue_id:String,pub criteria_revision:u64,pub lease_id:String,pub artifact_sha256:[u8;32]}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::Attempt;
    fn fixture()->(HubBinding,AdmissionGrant,Candidate){
        let required=Budget{compute_units:30,ai_tokens:10};
        let scope=Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),lease:"l".into(),epoch:1,expires_at_ms:1000};
        (HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),policy_revision:2,required,checked_at_ms:100,expires_at_ms:1000},
        AdmissionGrant{scope:scope.clone(),policy_revision:2,required,owner_limit:required,allowed:true,expires_at_ms:900},
        Candidate{attempt:Attempt{scope,id:1,reservation:required},policy_revision:Some(2),artifact_sha256:[1;32]})
    }
    #[test] fn exact_binding_preserves_local_permission(){
        let(b,mut g,c)=fixture();assert_eq!(b.admission(&g,101,30).unwrap().1,g);
        let r=b.prepare_return(&c,&g,[1;32],101,30).unwrap();
        assert_eq!(r.criteria_revision,2);assert_eq!(r.lease_id,"l");
        g.allowed=false;assert_eq!(b.prepare_return(&c,&g,[1;32],101,30),Err(BindingDeny::LocalPermission));
    }
    #[test] fn stale_and_changed_bindings_fail_closed(){
        for case in 0..9{
            let(mut b,g,mut c)=fixture();
            let (now,age,want)=match case{
                0=>(130,30,BindingDeny::Stale),
                1=>{b.checked_at_ms=101+HUB_CLOCK_AHEAD_MS+1;b.expires_at_ms=JSON_SAFE_MAX;(101,30,BindingDeny::Stale)},
                2=>{b.lease_id.push('x');(101,30,BindingDeny::Scope)},
                3=>{b.policy_revision=3;(101,30,BindingDeny::Policy)},
                4=>{b.required.ai_tokens+=1;(101,30,BindingDeny::Resource)},
                5=>{c.policy_revision=None;(101,30,BindingDeny::Policy)},
                6=>{b.agent_id.push('x');(101,30,BindingDeny::Scope)},
                7=>{b.expires_at_ms=800;(101,30,BindingDeny::Stale)},
                _=>(101,60001,BindingDeny::Stale),
            };
            assert_eq!(b.prepare_return(&c,&g,[1;32],now,age),Err(want));
        }
    }
    // DEV-TEST rehearsal 2026-12-22: a phone 0.45 s behind the Hub claimed the
    // mission and was then refused with -43 at every try.
    #[test] fn a_device_behind_the_hub_can_run_and_return(){
        for ahead in [0,1,450,HUB_CLOCK_AHEAD_MS]{
            let(mut b,mut g,mut c)=fixture();let end=500_000;
            b.checked_at_ms=101+ahead;b.expires_at_ms=end;g.scope.expires_at_ms=end;g.expires_at_ms=end-1;c.attempt.scope=g.scope.clone();
            assert!(b.admission(&g,101,30).is_ok(),"{ahead}");
            assert!(b.prepare_return(&c,&g,[1;32],101,30).is_ok(),"{ahead}");
            // the lease end still counts by the device's own clock
            g.scope.expires_at_ms=101;assert!(b.admission(&g,101,30).is_err());
        }
    }
    #[test] fn digest_mismatch_cannot_prepare_return(){
        let(b,g,c)=fixture();assert_eq!(b.prepare_return(&c,&g,[2;32],101,30),Err(BindingDeny::Artifact));
    }
}
