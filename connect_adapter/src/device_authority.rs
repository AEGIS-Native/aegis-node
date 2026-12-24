//! NE9: device consent narrows the existing local mission authority.
//! The platform must supply verified local enrollment and consent records.
//! This module does not enroll, authenticate a key, contact Hub, or store secrets.
use super::{LocalAuthority,node_enrollment::{EnrollmentBinding,StatusEvidence}};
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
/// Read-only narrowing evidence for selection preflight, not a lease,
/// reservation, observation of physical capacity, or permission to execute.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ConsentWindow{
    pub limit:Budget,
    pub expires_at_ms:u64,
    pub fresh_until_ms:u64,
}
impl ConsentWindow{
    pub fn allows(&self,required:Budget)->bool{
        required.compute_units<=self.limit.compute_units&&required.ai_tokens<=self.limit.ai_tokens
    }
}
/// Same local consent predicate for selection and final admission. No I/O.
/// The caller must independently verify enrolled status and capacity;
/// successful selection never replaces fresh execution authorization.
pub fn check_consent(expected:&DeviceIdentity,agent:&str,c:&DeviceConsent,now:u64,max_age_ms:u64)
    ->Option<ConsentWindow>{
    if !expected.valid()||agent.trim().is_empty()||agent.len()>256||
        expected.agent.as_deref().is_some_and(|bound|bound!=agent)||
        max_age_ms==0||max_age_ms>60_000||now==0||now>JSON_SAFE_MAX||
        !c.enabled||&c.identity!=expected||c.authorized_agent!=agent||
        c.checked_at_ms==0||c.checked_at_ms>now||
        c.expires_at_ms<=now||c.expires_at_ms<=c.checked_at_ms||
        c.expires_at_ms>JSON_SAFE_MAX||
        c.limit.compute_units>JSON_SAFE_MAX||c.limit.ai_tokens>JSON_SAFE_MAX{return None;}
    let fresh_until_ms=c.checked_at_ms.checked_add(max_age_ms)?;
    if now>=fresh_until_ms{return None;}
    Some(ConsentWindow{limit:c.limit,expires_at_ms:c.expires_at_ms,fresh_until_ms})
}
/// The owner's agreement as it stands now. The clock is read after the source, which stamps the time of its own look:
/// read before it, one tick between the two made the agreement one "from the future", and a computer that was ready
/// said that its last job was unfinished, or that the Hub was away (seen 2026-12-23).
pub fn agreed(source:&mut (impl DeviceConsentSource+?Sized),clock:impl FnOnce()->u64,identity:&DeviceIdentity,agent:&str)->Option<ConsentWindow>{
    let consent=source.current_cpu_time(agent)?;
    check_consent(identity,agent,&consent,clock(),20_000)
}
/// Must read current trusted local policy, not mission text or cached Hub data.
/// Missing/unverifiable enrollment, key, owner membership or agent-specific
/// local delegation returns None. The agent argument is a lookup key only.
pub trait DeviceConsentSource {
    fn current(&mut self,agent:&str)->Option<DeviceConsent>;
    /// Explicit installer-selected CPU profile, never inferred from a
    /// legacy numeric cap. Implementations must reread the protected setup.
    fn current_cpu_time(&mut self,_agent:&str)->Option<DeviceConsent>{None}
}
/// Opt-in composition for enrolled hosts. Reuses ConnectSession's existing
/// local-authority checks (including revocation on every active step).
/// Legacy hosts are unchanged until explicitly wired to this adapter.
pub struct DeviceAuthority<A,S>{
    local:A, source:S, expected:DeviceIdentity, max_age_ms:u64,
    observation_deadline:Option<u64>,
    enrolled:Option<EnrolledStatus>,
}
struct EnrolledStatus{
    binding:EnrollmentBinding,
    max_age_ms:u64,
    evidence:Option<StatusEvidence>,
    last_checked_ms:u64,
}
/// Freshness of an ALREADY authenticated, exact-binding status receipt.
/// Does not authenticate a receipt or establish consent/permission itself.
/// One predicate for preclaim, running refresh and final authority.
pub fn verified_status_deadline(binding:&EnrollmentBinding,e:&StatusEvidence,max_age_ms:u64,now:u64)->Option<u64>{
    if !binding.identity.valid()||!(1..=60_000).contains(&max_age_ms)||
        e.expires_at_ms>JSON_SAFE_MAX||e.expires_at_ms<=e.checked_at_ms||now==0||now>JSON_SAFE_MAX||
        e.checked_at_ms==0||e.checked_at_ms>now{return None;}
    let until=e.checked_at_ms.checked_add(max_age_ms)?.min(e.expires_at_ms);
    (until>now).then_some(until)
}
impl EnrolledStatus{
    fn deadline(&self,now:u64)->Option<u64>{
        verified_status_deadline(&self.binding,self.evidence.as_ref()?,self.max_age_ms,now)
    }
}
impl<A:LocalAuthority,S:DeviceConsentSource> DeviceAuthority<A,S>{
    pub fn new(local:A,source:S,expected:DeviceIdentity,max_age_ms:u64)->Option<Self>{
        if !expected.valid()||max_age_ms==0||max_age_ms>60_000{return None;}
        Some(Self{local,source,expected,max_age_ms,observation_deadline:None,enrolled:None})
    }
    /// New enrolled platform runtimes must use this path. A local consent
    /// read alone cannot refresh the independently authenticated Node status.
    /// The caller supplies an already verified, durably committed binding.
    /// Neither construction nor status refresh performs I/O or grants work.
    pub fn new_enrolled(local:A,source:S,binding:EnrollmentBinding,
        consent_max_age_ms:u64,status_max_age_ms:u64)->Option<Self>{
        if status_max_age_ms==0||status_max_age_ms>60_000||
            binding.expires_at_ms==0||binding.expires_at_ms>JSON_SAFE_MAX{return None;}
        let mut x=Self::new(local,source,binding.identity.clone(),consent_max_age_ms)?;
        x.enrolled=Some(EnrolledStatus{binding,max_age_ms:status_max_age_ms,
            evidence:None,last_checked_ms:0});
        Some(x)
    }
    /// Only the trusted platform may call this after fresh authenticated
    /// status verification with its committed credential. A failed check
    /// must call invalidate_status; old evidence cannot resurrect it.
    pub fn update_verified_status(&mut self,binding:&EnrollmentBinding,evidence:StatusEvidence)->bool{
        self.observation_deadline=Some(0);
        let now=self.local.now_ms();
        let Some(s)=self.enrolled.as_mut()else{return false;};
        s.evidence=None;
        if binding.identity!=s.binding.identity||binding.platform!=s.binding.platform||
            binding.credential_id!=s.binding.credential_id||
            binding.public_key_b64!=s.binding.public_key_b64||
            binding.expires_at_ms!=s.binding.expires_at_ms||
            evidence.checked_at_ms<=s.last_checked_ms||
            evidence.expires_at_ms<=evidence.checked_at_ms{return false;}
        let checked=evidence.checked_at_ms;
        s.evidence=Some(evidence);
        if s.deadline(now).is_none(){s.evidence=None;return false;}
        s.last_checked_ms=checked;
        true
    }
    /// The original verified status window, not a local grant or a
    /// reservation. Reuse the same freshness predicate as final admission.
    /// Missing, expired or invalidated evidence returns None; reading it
    /// cannot extend the window or authorize a worker.
    pub fn verified_status_window(&self,now:u64)->Option<(u64,u64)>{
        let s=self.enrolled.as_ref()?;
        Some((s.evidence.as_ref()?.checked_at_ms,s.deadline(now)?))
    }
    /// Failed, revoked or unavailable status is not a permission to reuse
    /// the previous sample. Do not start a refresh loop here.
    pub fn invalidate_status(&mut self){
        self.observation_deadline=Some(0);
        if let Some(s)=self.enrolled.as_mut(){s.evidence=None;}
    }
}
impl<A:LocalAuthority,S:DeviceConsentSource> LocalAuthority for DeviceAuthority<A,S>{
    fn now_ms(&mut self)->u64{self.local.now_ms()}
    fn observation_valid_until_ms(&self)->Option<u64>{self.observation_deadline}
    fn current(&mut self,a:&Attempt)->Option<AdmissionGrant>{self.current_inner(a,false)}
    fn current_cpu_time(&mut self,a:&Attempt)->Option<AdmissionGrant>{self.current_inner(a,true)}
}
impl<A:LocalAuthority,S:DeviceConsentSource> DeviceAuthority<A,S>{
    fn current_inner(&mut self,a:&Attempt,cpu:bool)->Option<AdmissionGrant>{
        self.observation_deadline=Some(0);
        // CPU-time permission requires explicit enrolled status, typed local
        // mission authority and typed device consent. Legacy is not fallback.
        if cpu&&(self.enrolled.is_none()||a.reservation.ai_tokens!=0||a.reservation.compute_units==0){return None;}
        if a.scope.agent.trim().is_empty()||a.scope.agent.len()>256||
            self.expected.agent.as_ref().is_some_and(|bound|bound!=&a.scope.agent)||
            a.scope.node!=self.expected.node{return None;}
        let mut grant=if cpu{self.local.current_cpu_time(a)?}else{self.local.current(a)?};
        let c=if cpu{self.source.current_cpu_time(&a.scope.agent)?}else{self.source.current(&a.scope.agent)?};
        if cpu&&(grant.owner_limit.ai_tokens!=0||c.limit.ai_tokens!=0){return None;}
        let now=self.local.now_ms();
        let consent=check_consent(&self.expected,&a.scope.agent,&c,now,self.max_age_ms)?;
        let mut freshness=consent.fresh_until_ms
            .min(self.local.observation_valid_until_ms().unwrap_or(u64::MAX));
        // Enrollment status remains independently required: a local consent
        // read can never refresh or substitute for verified remote status.
        if let Some(s)=&self.enrolled{
            freshness=freshness.min(s.deadline(now)?);
        }
        if now>=freshness||grant.expires_at_ms>JSON_SAFE_MAX||
            !grant.allowed||grant.scope!=a.scope||grant.required!=a.reservation||
            grant.expires_at_ms<=now||grant.expires_at_ms>grant.scope.expires_at_ms||
            !consent.allows(a.reservation){return None;}
        grant.owner_limit=Budget{
            compute_units:grant.owner_limit.compute_units.min(consent.limit.compute_units),
            ai_tokens:grant.owner_limit.ai_tokens.min(consent.limit.ai_tokens),
        };
        grant.expires_at_ms=grant.expires_at_ms.min(consent.expires_at_ms);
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
    fn enrolled_fixture()->(DeviceAuthority<Local,Consent>,Attempt,EnrollmentBinding){
        let (old,a)=fixture();
        let binding=EnrollmentBinding{identity:old.expected,platform:super::super::node_enrollment::Platform::Linux,
            credential_id:"fixture-record".into(),public_key_b64:"fixture-public".into(),expires_at_ms:900};
        let authority=DeviceAuthority::new_enrolled(old.local,old.source,binding.clone(),60,60).unwrap();
        (authority,a,binding)
    }
    #[test]
    fn an_agreement_read_a_moment_ago_is_never_from_the_future(){
        // A source that stamps its own look, and a clock that ticks at every look.
        struct Live<'a>(DeviceConsent,&'a std::cell::Cell<u64>);
        impl DeviceConsentSource for Live<'_>{
            fn current(&mut self,_:&str)->Option<DeviceConsent>{None}
            fn current_cpu_time(&mut self,_:&str)->Option<DeviceConsent>{
                self.1.set(self.1.get()+1);Some(DeviceConsent{checked_at_ms:self.1.get(),..self.0.clone()})
            }
        }
        let c=fixture().0.source.0.unwrap();let id=c.identity.clone();let at=std::cell::Cell::new(100u64);
        let tick=||{at.set(at.get()+1);at.get()};
        let before=tick();let mut live=Live(c,&at);let read=live.current_cpu_time("agent").unwrap();
        assert!(check_consent(&id,"agent",&read,before,20_000).is_none(),"the clock first: refused");
        for _ in 0..5{assert!(agreed(&mut live,tick,&id,"agent").is_some());}
        assert!(agreed(&mut live,tick,&id,"other").is_none());
        at.set(800);assert!(agreed(&mut live,tick,&id,"agent").is_none(),"over");
    }
    #[test]
    fn profiled_device_authority_never_borrows_legacy_permission(){
        struct CpuLocal(Local);
        impl LocalAuthority for CpuLocal{
            fn now_ms(&mut self)->u64{self.0.now}
            fn current(&mut self,_:&Attempt)->Option<AdmissionGrant>{None}
            fn current_cpu_time(&mut self,_:&Attempt)->Option<AdmissionGrant>{self.0.g.clone()}
        }
        struct CpuConsent(Consent);
        impl DeviceConsentSource for CpuConsent{
            fn current(&mut self,_:&str)->Option<DeviceConsent>{None}
            fn current_cpu_time(&mut self,_:&str)->Option<DeviceConsent>{self.0.0.clone()}
        }
        let (mut legacy,a,binding)=enrolled_fixture();
        assert!(legacy.update_verified_status(&binding,StatusEvidence{checked_at_ms:100,expires_at_ms:800}));
        assert!(legacy.current(&a).is_some());
        assert!(legacy.current_cpu_time(&a).is_none());
        legacy.local.g.as_mut().unwrap().owner_limit.ai_tokens=0;
        let mut cpu=DeviceAuthority::new_enrolled(CpuLocal(legacy.local),CpuConsent(legacy.source),binding.clone(),60,60).unwrap();
        assert!(cpu.current_cpu_time(&a).is_none());
        assert!(cpu.update_verified_status(&binding,StatusEvidence{checked_at_ms:100,expires_at_ms:800}));
        assert_eq!(cpu.current_cpu_time(&a).unwrap().owner_limit,b(40,0));
        assert!(cpu.current(&a).is_none());
        cpu.source.0.0.as_mut().unwrap().limit.ai_tokens=1;
        assert!(cpu.current_cpu_time(&a).is_none());
        cpu.source.0.0.as_mut().unwrap().limit.ai_tokens=0;
        cpu.source.0.0.as_mut().unwrap().enabled=false;
        assert!(cpu.current_cpu_time(&a).is_none());
    }
    #[test]
    fn selection_consent_is_not_enrolled_execution_authority(){
        let(mut x,a,binding)=enrolled_fixture();
        let c=x.source.0.clone().unwrap();
        let w=check_consent(&binding.identity,&a.scope.agent,&c,101,60).unwrap();
        assert_eq!(w.limit,b(40,0));assert_eq!(w.expires_at_ms,800);
        assert_eq!(w.fresh_until_ms,160);assert!(w.allows(a.reservation));
        assert!(!w.allows(b(41,0)));assert!(!w.allows(b(1,1)));
        // Valid local selection alone cannot launch an enrolled worker.
        assert!(x.current(&a).is_none());
        assert!(x.update_verified_status(&binding,StatusEvidence{checked_at_ms:100,expires_at_ms:800}));
        assert!(x.current(&a).is_some());
        x.source.0.as_mut().unwrap().enabled=false;
        assert!(x.current(&a).is_none());
        x.source.0=Some(c.clone());x.local.now=160;
        assert!(x.current(&a).is_none());
        assert!(check_consent(&binding.identity,&a.scope.agent,&c,160,60).is_none());
        for age in [0,60_001]{assert!(check_consent(&binding.identity,&a.scope.agent,&c,101,age).is_none());}
        assert!(check_consent(&binding.identity,"other-agent",&c,101,60).is_none());
    }
    #[test]
    fn enrolled_status_is_required_and_not_refreshed_by_local_consent(){
        let(mut x,a,binding)=enrolled_fixture();
        assert!(x.current(&a).is_none());
        assert!(x.update_verified_status(&binding,StatusEvidence{checked_at_ms:100,expires_at_ms:800}));
        assert_eq!(x.verified_status_window(101),Some((100,160)));
        assert_eq!(x.verified_status_window(99),None);
        assert_eq!(x.verified_status_window(160),None);
        let valid=StatusEvidence{checked_at_ms:100,expires_at_ms:800};
        assert_eq!(verified_status_deadline(&binding,&valid,60,101),Some(160));
        assert_eq!(verified_status_deadline(&binding,&valid,0,101),None);
        assert_eq!(verified_status_deadline(&binding,&valid,60,160),None);
        // The Hub has moved the end (3544): the one from the pairing, 900, ends nothing. The fresh answer's own end does.
        assert_eq!(binding.expires_at_ms,900);
        assert_eq!(verified_status_deadline(&binding,&StatusEvidence{checked_at_ms:950,expires_at_ms:2000},60,951),Some(1010));
        assert_eq!(verified_status_deadline(&binding,&StatusEvidence{checked_at_ms:950,expires_at_ms:960},60,951),Some(960));
        assert_eq!(verified_status_deadline(&binding,&StatusEvidence{checked_at_ms:950,expires_at_ms:JSON_SAFE_MAX+1},60,951),None);
        assert!(x.current(&a).is_some());
        assert_eq!(x.observation_valid_until_ms(),Some(160));
        x.local.now=159;
        x.source.0.as_mut().unwrap().checked_at_ms=159;
        assert!(x.current(&a).is_some());
        assert_eq!(x.observation_valid_until_ms(),Some(160));
        x.local.now=160;
        assert!(x.current(&a).is_none());
        assert!(x.update_verified_status(&binding,StatusEvidence{checked_at_ms:160,expires_at_ms:165}));
        assert!(x.current(&a).is_some());
        assert_eq!(x.observation_valid_until_ms(),Some(165));
        x.local.now=165;
        assert!(x.current(&a).is_none());
    }
    #[test]
    fn enrolled_status_failure_and_replay_clear_previous_authority(){
        let(mut x,a,binding)=enrolled_fixture();
        let old=StatusEvidence{checked_at_ms:100,expires_at_ms:800};
        assert!(x.update_verified_status(&binding,old.clone()));
        x.invalidate_status();
        assert_eq!(x.verified_status_window(101),None);
        assert!(x.current(&a).is_none());
        assert!(!x.update_verified_status(&binding,old));
        x.local.now=102;
        let mut wrong=binding.clone();wrong.credential_id.push('x');
        let e=StatusEvidence{checked_at_ms:102,expires_at_ms:800};
        assert!(!x.update_verified_status(&wrong,e.clone()));
        assert!(x.current(&a).is_none());
        assert!(x.update_verified_status(&binding,e));
        assert!(x.current(&a).is_some());
        let future=StatusEvidence{checked_at_ms:103,expires_at_ms:800};
        assert!(!x.update_verified_status(&binding,future));
        assert!(x.current(&a).is_none());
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
