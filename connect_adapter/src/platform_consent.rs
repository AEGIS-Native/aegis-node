//! First Mac/Android host composition: narrow existing device consent by
//! current OS lifecycle, owner priority, power/thermal and local stop state.
//! No new grant, budget, scheduler, storage, polling or platform API. The
//! installation's trusted platform adapter must supply the actual evidence.
use crate::device_authority::{DeviceConsent,DeviceConsentSource};
use crate::node_enrollment::Platform;
use aegis_node_core::admission::JSON_SAFE_MAX;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct PlatformSafety {
    pub platform:Platform,
    pub observed_at_ms:u64,
    pub valid_until_ms:u64,
    // None is unknown. An OS wake or network reachability alone never
    // establishes any of these predicates.
    pub execution_allowed:Option<bool>,
    pub owner_priority_clear:Option<bool>,
    pub power_thermal_safe:Option<bool>,
    pub local_stop_clear:Option<bool>,
}
/// Trusted local host boundary. Read current OS/installer state and a
/// trusted clock on the existing consent check, not an independent timer.
/// A missing observation, unsupported API or unavailable clock denies.
pub trait PlatformSafetySource {
    fn current(&mut self)->Option<(PlatformSafety,u64)>;
}
fn narrow(mut c:DeviceConsent,platform:Platform,s:PlatformSafety,now:u64)->Option<DeviceConsent>{
    if !matches!(platform,Platform::Macos|Platform::Android)||s.platform!=platform||
        now==0||now>JSON_SAFE_MAX||s.observed_at_ms==0||s.observed_at_ms>now||
        s.valid_until_ms<=now||s.valid_until_ms>JSON_SAFE_MAX||
        c.checked_at_ms==0||c.checked_at_ms>now||c.expires_at_ms<=now||
        c.expires_at_ms>JSON_SAFE_MAX||!c.enabled||
        [s.execution_allowed,s.owner_priority_clear,s.power_thermal_safe,s.local_stop_clear]
            .iter().any(|v|*v!=Some(true)){return None;}
    // Preserve oldest evidence and earliest expiry. Never increase limits,
    // replace identity, re-enable consent or extend its original lifetime.
    c.checked_at_ms=c.checked_at_ms.min(s.observed_at_ms);
    c.expires_at_ms=c.expires_at_ms.min(s.valid_until_ms);
    Some(c)
}
/// Opt-in wrapper for personal-device hosts only. Existing DeviceAuthority
/// still independently checks identity, enrolled status, grant, resource
/// capacity and freshness on every relevant step. Linux wiring is unchanged.
pub struct PlatformConsent<S,P>{
    platform:Platform,
    consent:S,
    safety:P,
}
impl<S:DeviceConsentSource,P:PlatformSafetySource> PlatformConsent<S,P>{
    pub fn new(platform:Platform,consent:S,safety:P)->Option<Self>{
        matches!(platform,Platform::Macos|Platform::Android).then_some(Self{platform,consent,safety})
    }
    fn restrict(&mut self,c:DeviceConsent)->Option<DeviceConsent>{
        let (s,now)=self.safety.current()?;
        narrow(c,self.platform,s,now)
    }
}
impl<S:DeviceConsentSource,P:PlatformSafetySource> DeviceConsentSource for PlatformConsent<S,P>{
    fn current(&mut self,agent:&str)->Option<DeviceConsent>{
        let c=self.consent.current(agent)?;
        self.restrict(c)
    }
    fn current_cpu_time(&mut self,agent:&str)->Option<DeviceConsent>{
        // Never synthesize a profiled grant from a legacy numeric budget.
        let c=self.consent.current_cpu_time(agent)?;
        self.restrict(c)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::device_authority::{DeviceIdentity,check_consent};
    use aegis_node_core::Budget;
    fn consent()->DeviceConsent{
        DeviceConsent{identity:DeviceIdentity{origin:"https://hub.example".into(),owner:"o".into(),
            agent:Some("a".into()),node:"n".into(),key_generation:1,public_key_fingerprint:[1;32]},
            authorized_agent:"a".into(),enabled:true,checked_at_ms:950,expires_at_ms:1200,
            limit:Budget{compute_units:30,ai_tokens:0}}
    }
    fn safe(platform:Platform)->PlatformSafety{
        PlatformSafety{platform,observed_at_ms:900,valid_until_ms:1100,execution_allowed:Some(true),
            owner_priority_clear:Some(true),power_thermal_safe:Some(true),local_stop_clear:Some(true)}
    }
    struct Source{legacy:bool,cpu:bool}
    impl DeviceConsentSource for Source{
        fn current(&mut self,_:&str)->Option<DeviceConsent>{self.legacy.then(consent)}
        fn current_cpu_time(&mut self,_:&str)->Option<DeviceConsent>{self.cpu.then(consent)}
    }
    struct Safety(Option<(PlatformSafety,u64)>);
    impl PlatformSafetySource for Safety{
        fn current(&mut self)->Option<(PlatformSafety,u64)>{self.0}
    }
    #[test] fn both_platforms_only_narrow_existing_consent(){
        for platform in [Platform::Macos,Platform::Android]{
            let c=consent();
            let narrowed=narrow(c.clone(),platform,safe(platform),1000).unwrap();
            assert_eq!(narrowed.identity,c.identity);
            assert_eq!(narrowed.authorized_agent,c.authorized_agent);
            assert_eq!(narrowed.limit,c.limit);
            assert_eq!(narrowed.checked_at_ms,900);
            assert_eq!(narrowed.expires_at_ms,1100);
            assert!(check_consent(&c.identity,"a",&narrowed,1000,100).is_none());
            assert!(check_consent(&c.identity,"a",&narrowed,1000,101).is_some());
            assert!(check_consent(&c.identity,"a",&narrowed,1100,1000).is_none());
            assert!(check_consent(&c.identity,"other",&narrowed,1000,1000).is_none());
        }
    }
    #[test] fn every_unknown_or_unsafe_gate_denies(){
        let p=Platform::Android;
        for denied in [None,Some(false)]{
            for i in 0..4{
                let mut s=safe(p);
                match i{0=>s.execution_allowed=denied,1=>s.owner_priority_clear=denied,
                    2=>s.power_thermal_safe=denied,_=>s.local_stop_clear=denied}
                assert!(narrow(consent(),p,s,1000).is_none());
            }
        }
    }
    #[test] fn bad_clock_stale_or_cross_platform_evidence_denies(){
        let p=Platform::Macos;
        for s in [PlatformSafety{observed_at_ms:0,..safe(p)},
            PlatformSafety{observed_at_ms:1001,..safe(p)},
            PlatformSafety{valid_until_ms:1000,..safe(p)},
            PlatformSafety{valid_until_ms:JSON_SAFE_MAX+1,..safe(p)},
            safe(Platform::Android)]{
            assert!(narrow(consent(),p,s,1000).is_none());
        }
        let mut c=consent();c.enabled=false;
        assert!(narrow(c,p,safe(p),1000).is_none());
        let mut c=consent();c.checked_at_ms=1001;
        assert!(narrow(c,p,safe(p),1000).is_none());
    }
    #[test] fn wrapper_never_falls_back_and_rechecks_local_stop(){
        let p=Platform::Android;
        let mut w=PlatformConsent::new(p,Source{legacy:true,cpu:false},Safety(Some((safe(p),1000)))).unwrap();
        assert!(w.current("a").is_some());
        assert!(w.current_cpu_time("a").is_none());
        w.consent.cpu=true;
        assert!(w.current_cpu_time("a").is_some());
        w.safety.0=Some((PlatformSafety{local_stop_clear:Some(false),..safe(p)},1000));
        assert!(w.current("a").is_none());
        assert!(w.current_cpu_time("a").is_none());
        w.safety.0=None;
        assert!(w.current_cpu_time("a").is_none());
        assert!(PlatformConsent::new(Platform::Linux,Source{legacy:true,cpu:true},Safety(None)).is_none());
    }
}
