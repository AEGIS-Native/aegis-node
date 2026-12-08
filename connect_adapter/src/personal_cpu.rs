//! Personal-device CPU admission boundary. Uses the existing typed
//! CpuTimeDevice observations; never derives capacity from thermal state,
//! battery percentage, a configured cap, or a CPU-rate limit.
use aegis_node_core::{Budget,admission::{Availability,Observation,Resources,
    ProfiledBudget,ProfiledResources,CPU_TIME_US_V1,JSON_SAFE_MAX}};
use crate::node_enrollment::Platform;

/// Evidence from the reviewed local worker provider, NOT a remote mission
/// or capability flag. A platform probe must verify both the bounded worker
/// and the actual enforced cumulative limit. Unsupported remains None.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct CpuWorkerEvidence{
    pub platform:Platform,
    pub observed_at_ms:u64,
    pub valid_until_ms:u64,
    pub idle_cpu_us:u64,
    pub enforced_cpu_us:u64,
    pub single_process_contained:bool,
    pub memory_limit_enforced:bool,
    pub exact_stop_reap_supported:bool,
}
/// Project only a fully evidenced provider into the existing CPU-profile
/// path. No local allocation, grant, launch, or new budget store.
pub fn cpu_inputs(platform:Platform,owner:ProfiledBudget<'_>,e:Option<CpuWorkerEvidence>,now:u64)
    ->Option<(ProfiledResources<'static>,ProfiledResources<'static>)>{
    let e=e?;
    if !matches!(platform,Platform::Macos|Platform::Android)||e.platform!=platform||
        owner.profile!=CPU_TIME_US_V1||owner.budget.ai_tokens!=0||
        !(1..=JSON_SAFE_MAX).contains(&owner.budget.compute_units)||
        !(1..=JSON_SAFE_MAX).contains(&now)||e.observed_at_ms==0||e.observed_at_ms>now||
        e.valid_until_ms<=now||e.valid_until_ms>JSON_SAFE_MAX||
        e.valid_until_ms-e.observed_at_ms>60_000||
        e.idle_cpu_us>JSON_SAFE_MAX||!(1..=JSON_SAFE_MAX).contains(&e.enforced_cpu_us)||
        !e.single_process_contained||!e.memory_limit_enforced||!e.exact_stop_reap_supported{
        return None;
    }
    let sample=|n|ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{
        compute:Some(Observation{availability:Availability::Available(n),
            observed_at_ms:e.observed_at_ms,expires_at_ms:e.valid_until_ms}),ai:None}};
    Some((sample(e.idle_cpu_us),sample(e.enforced_cpu_us.min(owner.budget.compute_units))))
}

/// Do not infer successful worker containment from platform name, API level,
/// app install, permission, or CPU backstop diagnostic. Native providers
/// start with no evidence until verified; Linux is not routed through here.
pub fn unverified_personal_cpu_inputs()->(Resources,Resources){
    let unknown=Resources{compute:None,ai:None};(unknown,unknown)
}

#[cfg(test)]
mod tests{
    use super::*;
    use aegis_node_core::admission::cpu_time_v1_inputs;
    fn cap()->ProfiledBudget<'static>{ProfiledBudget{profile:CPU_TIME_US_V1,budget:Budget{compute_units:2_000_000,ai_tokens:0}}}
    fn e()->CpuWorkerEvidence{CpuWorkerEvidence{platform:Platform::Macos,observed_at_ms:900,valid_until_ms:1100,
        idle_cpu_us:3_000_000,enforced_cpu_us:2_500_000,single_process_contained:true,
        memory_limit_enforced:true,exact_stop_reap_supported:true}}
    #[test]fn only_verified_same_unit_evidence_enters_existing_profile(){
        let (observed,enforced)=cpu_inputs(Platform::Macos,cap(),Some(e()),1000).unwrap();
        assert_eq!(observed.resources.compute.unwrap().availability,Availability::Available(3_000_000));
        assert_eq!(enforced.resources.compute.unwrap().availability,Availability::Available(2_000_000));
        assert!(cpu_time_v1_inputs(cap(),cap(),observed,enforced,1000).is_ok());
        assert_eq!(observed.resources.compute.unwrap().expires_at_ms,1100);
        assert_eq!(unverified_personal_cpu_inputs(),(Resources{compute:None,ai:None},Resources{compute:None,ai:None}));
    }
    #[test]fn unsafe_unknown_stale_and_wrong_platform_deny(){
        for bad in [CpuWorkerEvidence{single_process_contained:false,..e()},
            CpuWorkerEvidence{memory_limit_enforced:false,..e()},
            CpuWorkerEvidence{exact_stop_reap_supported:false,..e()},
            CpuWorkerEvidence{enforced_cpu_us:0,..e()},CpuWorkerEvidence{observed_at_ms:1001,..e()},
            CpuWorkerEvidence{valid_until_ms:1000,..e()},CpuWorkerEvidence{valid_until_ms:100_000,..e()}]{
            assert!(cpu_inputs(Platform::Macos,cap(),Some(bad),1000).is_none());
        }
        assert!(cpu_inputs(Platform::Android,cap(),Some(e()),1000).is_none());
        assert!(cpu_inputs(Platform::Macos,cap(),None,1000).is_none());
        assert!(cpu_inputs(Platform::Macos,ProfiledBudget{profile:"legacy",..cap()},Some(e()),1000).is_none());
        assert!(cpu_inputs(Platform::Macos,ProfiledBudget{budget:Budget{compute_units:2_000_000,ai_tokens:1},..cap()},Some(e()),1000).is_none());
    }
}
