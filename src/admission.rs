//! NI11 local admission bridge. Inputs are typed observations from the trusted
//! supervisor and current authenticated Connect grant, never raw network claims.
//! This does not grant authority, reserve globally, spawn or attest a worker.
use crate::{Attempt, Budget, Core, Deny, Scope};

/// Exact integer subset shared with Hub JSON. No rounding or truncation.
pub const JSON_SAFE_MAX: u64 = (1u64 << 53) - 1;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissionOffer {
    pub mission: String,
    pub policy_revision: u64,
    pub open: bool,
    pub required: Budget,
}
/// Constructed only after re-reading the current mission and authenticated
/// owner/lease permission; the current supervisor owns this trust boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionGrant {
    pub scope: Scope,
    pub policy_revision: u64,
    pub required: Budget,
    pub owner_limit: Budget,
    pub allowed: bool,
    pub expires_at_ms: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability { Unknown, Unavailable, Available(u64) }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub availability: Availability,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
}
impl Observation {
    /// A trusted sampler still has to supply bounded, current evidence.
    /// Validate before a sample enters the shared reservation window;
    /// invalid values must not be narrowed into apparently valid capacity.
    pub(crate) fn valid_at(&self, now:u64)->bool {
        now>0 && now<=JSON_SAFE_MAX &&
        self.observed_at_ms>0 && self.observed_at_ms<=now &&
        self.expires_at_ms>now && self.expires_at_ms<=JSON_SAFE_MAX &&
        self.expires_at_ms>self.observed_at_ms &&
        !matches!(self.availability,Availability::Available(n) if n>JSON_SAFE_MAX)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resources {
    pub compute: Option<Observation>,
    pub ai: Option<Observation>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dimension { Compute, Ai }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionDeny {
    MissionNotOpen, InvalidRequirement, StaleGrant, OwnerPermission,
    OwnerLimit(Dimension), Unknown(Dimension), Unavailable(Dimension),
    Insufficient(Dimension), Core(Deny),
}
fn valid(b: Budget) -> bool {
    (b.compute_units > 0 || b.ai_tokens > 0) &&
        b.compute_units <= JSON_SAFE_MAX && b.ai_tokens <= JSON_SAFE_MAX
}
fn check(d: Dimension, need: u64, cap: u64, observed: Option<Observation>, now: u64)
    -> Result<(), AdmissionDeny> {
    if need == 0 { return Ok(()); }
    if need > cap { return Err(AdmissionDeny::OwnerLimit(d)); }
    let o = observed.ok_or(AdmissionDeny::Unknown(d))?;
    if !o.valid_at(now) {
        return Err(AdmissionDeny::Unknown(d));
    }
    match o.availability {
        Availability::Unknown => Err(AdmissionDeny::Unknown(d)),
        Availability::Unavailable => Err(AdmissionDeny::Unavailable(d)),
        Availability::Available(n) if n < need => Err(AdmissionDeny::Insufficient(d)),
        Availability::Available(_) => Ok(()),
    }
}
impl Core {
    /// Admission and the existing single-lease reservation are one synchronous
    /// operation. Rejections never mutate the Core. The caller must still
    /// serialize device-wide reservations, persist admission before spawn,
    /// cancel on revocation, and authenticate the grant and observations.
    pub fn begin_discovered(&mut self, attempt: Attempt, offer: &MissionOffer,
        grant: &AdmissionGrant, resources: Resources, now_ms: u64)
        -> Result<(), AdmissionDeny> {
        if !offer.open { return Err(AdmissionDeny::MissionNotOpen); }
        if !valid(offer.required) || offer.policy_revision == 0 ||
            offer.policy_revision > JSON_SAFE_MAX {
            return Err(AdmissionDeny::InvalidRequirement);
        }
        if grant.scope != attempt.scope || offer.mission != grant.scope.mission ||
            grant.policy_revision != offer.policy_revision ||
            grant.required != offer.required || attempt.reservation != offer.required ||
            grant.expires_at_ms <= now_ms ||
            grant.expires_at_ms > grant.scope.expires_at_ms {
            return Err(AdmissionDeny::StaleGrant);
        }
        if !grant.allowed { return Err(AdmissionDeny::OwnerPermission); }
        check(Dimension::Compute, offer.required.compute_units,
            grant.owner_limit.compute_units, resources.compute, now_ms)?;
        check(Dimension::Ai, offer.required.ai_tokens,
            grant.owner_limit.ai_tokens, resources.ai, now_ms)?;
        self.begin(attempt, now_ms).map_err(AdmissionDeny::Core)?;
        self.active_revision=Some(offer.policy_revision);
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Phase;
    fn b(c:u64,a:u64)->Budget { Budget{compute_units:c,ai_tokens:a} }
    fn fixture()->(Core,Attempt,MissionOffer,AdmissionGrant,Resources) {
        let scope=Scope{mission:"mission-1".into(),agent:"agent-1".into(),
            node:"node-1".into(),lease:"lease-1".into(),epoch:1,expires_at_ms:2000};
        let required=b(30,10);
        (Core::new(scope.clone(),b(100,20)).unwrap(),
        Attempt{scope:scope.clone(),id:1,reservation:required},
        MissionOffer{mission:scope.mission.clone(),policy_revision:2,open:true,required},
        AdmissionGrant{scope,policy_revision:2,required,owner_limit:b(40,20),
            allowed:true,expires_at_ms:1100},
        Resources{compute:Some(obs(30)),ai:Some(obs(10))})
    }
    fn obs(n:u64)->Observation {Observation{availability:Availability::Available(n),
        observed_at_ms:900,expires_at_ms:1100}}
    #[test] fn reserve_exact_once_and_finish_candidate() {
        let (mut c,a,o,g,r)=fixture();
        c.begin_discovered(a.clone(),&o,&g,r,1000).unwrap();
        assert_eq!(c.remaining(),b(70,10));assert_eq!(c.phase(),Phase::Running);
        assert_eq!(c.begin_discovered(a.clone(),&o,&g,r,1000),Err(AdmissionDeny::Core(Deny::Replay)));
        assert_eq!(c.finish(&a,[1;32],1001).unwrap().attempt,a);
        assert_eq!(c.phase(),Phase::Candidate);
    }
    #[test] fn stale_or_unapproved_grant_never_reserves() {
        for case in 0..10 {
            let (mut c,mut a,mut o,mut g,r)=fixture();
            let expected=match case {
                0=>{o.open=false;AdmissionDeny::MissionNotOpen},
                1=>{o.policy_revision+=1;AdmissionDeny::StaleGrant},
                2=>{o.mission.push('x');AdmissionDeny::StaleGrant},
                3=>{g.scope.epoch+=1;AdmissionDeny::StaleGrant},
                4=>{g.expires_at_ms=1000;AdmissionDeny::StaleGrant},
                5=>{g.expires_at_ms=2001;AdmissionDeny::StaleGrant},
                6=>{g.allowed=false;AdmissionDeny::OwnerPermission},
                7=>{a.reservation=b(1,1);AdmissionDeny::StaleGrant},
                8=>{o.required=b(0,0);AdmissionDeny::InvalidRequirement},
                _=>{o.required=b(JSON_SAFE_MAX+1,0);AdmissionDeny::InvalidRequirement},
            };
            assert_eq!(c.begin_discovered(a,&o,&g,r,1000),Err(expected));
            assert_eq!(c.remaining(),b(100,20));assert_eq!(c.phase(),Phase::Ready);
        }
    }
    #[test] fn separate_resources_and_freshness() {
        for case in 0..8 {
            let (mut c,a,o,mut g,mut r)=fixture();
            let expected=match case {
                0=>{r.ai=None;AdmissionDeny::Unknown(Dimension::Ai)},
                1=>{r.ai=Some(obs(9));AdmissionDeny::Insufficient(Dimension::Ai)},
                2=>{r.ai.as_mut().unwrap().expires_at_ms=1000;AdmissionDeny::Unknown(Dimension::Ai)},
                3=>{r.ai.as_mut().unwrap().observed_at_ms=1001;AdmissionDeny::Unknown(Dimension::Ai)},
                4=>{r.compute.as_mut().unwrap().availability=Availability::Unavailable;AdmissionDeny::Unavailable(Dimension::Compute)},
                5=>{g.owner_limit.ai_tokens=9;AdmissionDeny::OwnerLimit(Dimension::Ai)},
                6=>{r.compute=Some(obs(29));AdmissionDeny::Insufficient(Dimension::Compute)},
                _=>{r.compute.as_mut().unwrap().availability=Availability::Unknown;AdmissionDeny::Unknown(Dimension::Compute)},
            };
            assert_eq!(c.begin_discovered(a,&o,&g,r,1000),Err(expected));
            assert_eq!(c.remaining(),b(100,20));
        }
    }
    #[test] fn invalid_resource_observations_do_not_reserve(){
        for invalid in [
            Observation{observed_at_ms:0,..obs(30)},
            Observation{expires_at_ms:JSON_SAFE_MAX+1,..obs(30)},
            obs(JSON_SAFE_MAX+1),
        ]{
            for compute in [true,false]{
                let(mut c,a,o,g,mut r)=fixture();
                let dim=if compute{r.compute=Some(invalid);Dimension::Compute}
                    else{r.ai=Some(invalid);Dimension::Ai};
                assert_eq!(c.begin_discovered(a,&o,&g,r,1000),Err(AdmissionDeny::Unknown(dim)));
                assert_eq!(c.remaining(),b(100,20));
                assert_eq!(c.phase(),Phase::Ready);
            }
        }
    }
    #[test] fn retry_cannot_bypass_existing_core_budget_or_revocation() {
        let (mut c,mut a,o,g,r)=fixture();
        c.begin_discovered(a.clone(),&o,&g,r,1000).unwrap();c.interrupted(&a).unwrap();
        a.id=2;c.begin_discovered(a.clone(),&o,&g,r,1001).unwrap();c.interrupted(&a).unwrap();
        a.id=3;assert_eq!(c.begin_discovered(a.clone(),&o,&g,r,1002),Err(AdmissionDeny::Core(Deny::Budget)));
        assert_eq!(c.remaining(),b(40,0));c.revoke();
        assert_eq!(c.begin_discovered(a,&o,&g,r,1003),Err(AdmissionDeny::Core(Deny::Revoked)));
    }
    #[test] fn zero_dimension_does_not_require_observation() {
        let (mut c,mut a,mut o,mut g,mut r)=fixture();
        let budget=b(30,0);a.reservation=budget;o.required=budget;g.required=budget;
        g.owner_limit.ai_tokens=0;r.ai=None;
        c.begin_discovered(a,&o,&g,r,1000).unwrap();
        assert_eq!(c.remaining(),b(70,20));
    }
}
