//! NE9: device consent narrows the existing local mission authority.
//! The platform must supply verified local enrollment and consent records.
//! This module does not enroll, authenticate a key, contact Hub, or store secrets.
use super::LocalAuthority;
use aegis_node_core::{Attempt,Budget};
use aegis_node_core::admission::{AdmissionGrant,JSON_SAFE_MAX};

/// Trusted installation binding, separate from the mission lease epoch.
/// The fingerprint is public key evidence from the platform's verifier.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct DeviceIdentity {
    pub origin:String,
    pub owner:String,
    /// None is owner-level enrollment, not permission for arbitrary agents.
    pub agent:Option<String>,
    pub node:String,
    pub key_generation:u64,
    pub public_key_fingerprint:[u8;32],
}
impl DeviceIdentity {
    fn valid(&self)->bool{
        [&self.origin,&self.owner,&self.node].iter()
            .all(|s|!s.trim().is_empty()&&s.len()<=256)
            &&self.agent.as_ref().map_or(true,|s|!s.trim().is_empty()&&s.len()<=256)
            &&self.key_generation>0&&self.public_key_fingerprint!=[0;32]
    }
}
#[derive(Debug,Clone)]
pub struct DeviceConsent {
    pub identity:DeviceIdentity,
    /// Exact agent whose owner membership and local delegation the trusted
    /// source checked. Never fill this solely from an attempt's claimed agent.
    pub authorized_agent:String,
    pub enabled:bool,
    pub checked_at_ms:u64,
    pub expires_at_ms:u64,
    pub limit:Budget,
}
/// Must read current trusted local policy, not mission text or cached Hub data.
/// Missing/unverifiable enrollment, key, owner membership or agent-specific
/// local delegation returns None. The agent argument is a lookup key only.
pub trait DeviceConsentSource {
    fn current(&mut self,agent:&str)->Option<DeviceConsent>;
}
/// Opt-in composition for enrolled hosts. Reuses ConnectSession's existing
/// local-authority checks (including revocation on every active step).
/// Legacy hosts are unchanged until explicitly wired to this adapter.
pub struct DeviceAuthority<A,S>{
    local:A, source:S, expected:DeviceIdentity, max_age_ms:u64,
    observation_deadline:Option<u64>,
}
impl<A:LocalAuthority,S:DeviceConsentSource> DeviceAuthority<A,S>{
    pub fn new(local:A,source:S,expected:DeviceIdentity,max_age_ms:u64)->Option<Self>{
        if !expected.valid()||max_age_ms==0||max_age_ms>60_000{return None;}
        Some(Self{local,source,expected,max_age_ms,observation_deadline:None})
    }
}
impl<A:LocalAuthority,S:DeviceConsentSource> LocalAuthority for DeviceAuthority<A,S>{
    fn now_ms(&mut self)->u64{self.local.now_ms()}
    fn observation_valid_until_ms(&self)->Option<u64>{self.observation_deadline}
    fn current(&mut self,a:&Attempt)->Option<AdmissionGrant>{
        self.observation_deadline=Some(0);
        if a.scope.agent.trim().is_empty()||a.scope.agent.len()>256||
            self.expected.agent.as_ref().is_some_and(|bound|bound!=&a.scope.agent)||
            a.scope.node!=self.expected.node{return None;}
        let mut grant=self.local.current(a)?;
        let c=self.source.current(&a.scope.agent)?;
        let now=self.local.now_ms();
        let freshness=c.checked_at_ms.checked_add(self.max_age_ms)?
            .min(self.local.observation_valid_until_ms().unwrap_or(u64::MAX));
        if now>=freshness||now>JSON_SAFE_MAX||
            c.expires_at_ms>JSON_SAFE_MAX||grant.expires_at_ms>JSON_SAFE_MAX||
            !grant.allowed||grant.scope!=a.scope||grant.required!=a.reservation||
            grant.expires_at_ms<=now||grant.expires_at_ms>grant.scope.expires_at_ms||
            !c.enabled||c.identity!=self.expected||c.authorized_agent!=a.scope.agent||
            now==0||c.checked_at_ms==0||
            c.checked_at_ms>now||now-c.checked_at_ms>=self.max_age_ms||
            c.expires_at_ms<=now||c.expires_at_ms<=c.checked_at_ms||
            c.limit.compute_units>JSON_SAFE_MAX||c.limit.ai_tokens>JSON_SAFE_MAX{return None;}
        grant.owner_limit=Budget{
            compute_units:grant.owner_limit.compute_units.min(c.limit.compute_units),
            ai_tokens:grant.owner_limit.ai_tokens.min(c.limit.ai_tokens),
        };
        grant.expires_at_ms=grant.expires_at_ms.min(c.expires_at_ms);
        if a.reservation.compute_units>grant.owner_limit.compute_units||
            a.reservation.ai_tokens>grant.owner_limit.ai_tokens{return None;}
        self.observation_deadline=Some(freshness);
        Some(grant)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use aegis_node_core::Scope;
    struct Local{now:u64,g:Option<AdmissionGrant>}
    impl LocalAuthority for Local{
        fn now_ms(&mut self)->u64{self.now}
        fn current(&mut self,_:&Attempt)->Option<AdmissionGrant>{self.g.clone()}
    }
    struct Consent(Option<DeviceConsent>);
    impl DeviceConsentSource for Consent{
        fn current(&mut self,_:&str)->Option<DeviceConsent>{self.0.clone()}
    }
    fn b(c:u64,a:u64)->Budget{Budget{compute_units:c,ai_tokens:a}}
    fn fixture()->(DeviceAuthority<Local,Consent>,Attempt){
        let identity=DeviceIdentity{origin:"https://hub.example".into(),owner:"owner".into(),
            agent:Some("agent".into()),node:"node".into(),key_generation:1,public_key_fingerprint:[7;32]};
        let scope=Scope{mission:"mission".into(),agent:"agent".into(),node:"node".into(),
            lease:"lease".into(),epoch:2,expires_at_ms:1000};
        let a=Attempt{scope:scope.clone(),id:1,reservation:b(30,0)};
        let g=AdmissionGrant{scope,policy_revision:1,required:a.reservation,
            owner_limit:b(100,20),allowed:true,expires_at_ms:900};
        let c=DeviceConsent{identity:identity.clone(),authorized_agent:"agent".into(),enabled:true,checked_at_ms:100,
            expires_at_ms:800,limit:b(40,0)};
        (DeviceAuthority::new(Local{now:101,g:Some(g)},Consent(Some(c)),identity,60).unwrap(),a)
    }
    #[test]
    fn consent_only_narrows_existing_grant_and_preserves_lease(){
        let (mut x,a)=fixture();
        let g=x.current(&a).unwrap();
        assert_eq!(g.scope,a.scope);assert_eq!(g.owner_limit,b(40,0));
        assert_eq!(g.expires_at_ms,800);
        x.source.0.as_mut().unwrap().limit=b(200,200);
        assert_eq!(x.current(&a).unwrap().owner_limit,b(100,20));
        x.local.g=None;assert!(x.current(&a).is_none());
    }
    #[test]
    fn observation_freshness_is_separate_from_lease_lifetime(){
        let (mut x,a)=fixture();
        assert_eq!(x.current(&a).unwrap().expires_at_ms,800);
        assert_eq!(x.observation_valid_until_ms(),Some(160));
        x.local.now=159;
        assert!(x.current(&a).is_some());
        x.local.now=160;
        assert!(x.current(&a).is_none());
        assert_eq!(x.observation_valid_until_ms(),Some(0));
        x.source.0.as_mut().unwrap().checked_at_ms=160;
        assert_eq!(x.current(&a).unwrap().expires_at_ms,800);
        assert_eq!(x.observation_valid_until_ms(),Some(220));
    }
    #[test]
    fn deny_wrong_binding_stale_revoke_and_exhausted_consent(){
        for case in 0..14{
            let (mut x,mut a)=fixture();
            let c=x.source.0.as_mut().unwrap();
            match case{
                0=>c.enabled=false,
                1=>c.identity.owner.push('x'),
                2=>c.identity.origin.push('x'),
                3=>c.identity.agent=Some("other".into()),
                4=>c.identity.node.push('x'),
                5=>c.identity.key_generation+=1,
                6=>c.identity.public_key_fingerprint=[8;32],
                7=>c.expires_at_ms=101,
                8=>c.checked_at_ms=102,
                9=>x.local.now=160,
                10=>c.limit=b(29,0),
                11=>a.scope.node.push('x'),
                12=>x.local.g.as_mut().unwrap().allowed=false,
                _=>{x.source.0=None;},
            }
            assert!(x.current(&a).is_none(),"case {}",case);
        }
    }
    #[test]
    fn owner_node_requires_explicit_current_delegation_for_each_agent(){
        let (mut x,mut a)=fixture();
        x.expected.agent=None;
        x.source.0.as_mut().unwrap().identity.agent=None;
        assert!(x.current(&a).is_some());
        a.scope.agent="second-agent".into();
        x.local.g.as_mut().unwrap().scope=a.scope.clone();
        // A new mission grant is not sufficient to borrow the old delegation.
        assert!(x.current(&a).is_none());
        x.source.0.as_mut().unwrap().authorized_agent=a.scope.agent.clone();
        assert!(x.current(&a).is_some());
        // Owner/origin mismatch cannot be repaired by an agent grant.
        x.source.0.as_mut().unwrap().identity.owner="other-owner".into();
        assert!(x.current(&a).is_none());
    }
    #[test]
    fn agent_bound_node_cannot_be_widened_by_new_local_delegation(){
        let (mut x,mut a)=fixture();
        a.scope.agent="second-agent".into();
        x.local.g.as_mut().unwrap().scope=a.scope.clone();
        x.source.0.as_mut().unwrap().authorized_agent=a.scope.agent.clone();
        assert!(x.current(&a).is_none());
        x.source.0.as_mut().unwrap().identity.agent=None;
        assert!(x.current(&a).is_none());
    }
    #[test]
    fn revoke_after_admission_and_clock_failure_are_visible_on_next_check(){
        let (mut x,a)=fixture();assert!(x.current(&a).is_some());
        x.source.0.as_mut().unwrap().enabled=false;assert!(x.current(&a).is_none());
        x.source.0.as_mut().unwrap().enabled=true;
        x.local.now=0;assert!(x.current(&a).is_none());
    }
}
