//! Personal-device CPU admission boundary. Uses the existing typed
//! CpuTimeDevice reservation engine. Mac uses measured idle; Android uses
//! explicit owner allocation (decision 29042), never labeled measured idle.
use aegis_node_core::{Budget,admission::{Availability,Observation,Resources,
    ProfiledBudget,ProfiledResources,CPU_TIME_US_V1,JSON_SAFE_MAX}};
use crate::node_enrollment::Platform;

/// Different sources must not be reinterpreted as each other. Android's
/// daily allocation belongs to the existing durable device window; the
/// trusted installer keeps its original day settings immutable for that
/// window. Changes require stop/reconcile, not a reset or a new same-day
/// window. No automatic day rollover is implemented here.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum CpuSupply{
    MeasuredIdle{idle_cpu_us:u64},
    // Physical observation gates each turn; the immutable existing owner
    // allocation is a separate cumulative accounting input, not idle.
    MeasuredAllocated{idle_cpu_us:u64,per_day_cpu_us:u64,day_start_ms:u64,day_end_ms:u64},
    OwnerAllocated{per_wake_cpu_us:u64,per_day_cpu_us:u64,day_start_ms:u64,day_end_ms:u64},
}
impl CpuSupply{
    pub fn label(self)->&'static str{match self{
        Self::MeasuredIdle{..}|Self::MeasuredAllocated{..}=>"measured_idle",
        Self::OwnerAllocated{..}=>"allocated",
    }}
    pub fn matches_window(self,start:u64,end:u64)->bool{
        match self{
            Self::MeasuredIdle{..}=>true,
            Self::OwnerAllocated{day_start_ms,day_end_ms,..}|Self::MeasuredAllocated{day_start_ms,day_end_ms,..}=>start==day_start_ms&&end==day_end_ms,
        }
    }
    pub fn matches_device(self,device:&aegis_node_core::device::store::CpuTimeDevice)->bool{
        match self{
            Self::MeasuredIdle{..}=>true,
            Self::OwnerAllocated{per_day_cpu_us,day_start_ms,day_end_ms,..}|
            Self::MeasuredAllocated{per_day_cpu_us,day_start_ms,day_end_ms,..}=>
                device.matches_allocated_day(day_start_ms,day_end_ms,per_day_cpu_us),
        }
    }
    fn ceiling(self,platform:Platform,now:u64)->Option<u64>{
        match (platform,self){
            (Platform::Macos,Self::MeasuredIdle{idle_cpu_us}) if idle_cpu_us<=JSON_SAFE_MAX=>Some(idle_cpu_us),
            (Platform::Macos,Self::MeasuredAllocated{idle_cpu_us,per_day_cpu_us,day_start_ms,day_end_ms})
                if (1..=JSON_SAFE_MAX).contains(&idle_cpu_us)&&(1..=JSON_SAFE_MAX).contains(&per_day_cpu_us)&&
                    day_start_ms>0&&day_start_ms<=now&&now<day_end_ms&&day_end_ms<=JSON_SAFE_MAX&&
                    day_end_ms-day_start_ms<=86_400_000=>Some(per_day_cpu_us),
            (Platform::Android,Self::OwnerAllocated{per_wake_cpu_us,per_day_cpu_us,day_start_ms,day_end_ms})
                if (1..=JSON_SAFE_MAX).contains(&per_day_cpu_us)&&per_wake_cpu_us>0&&per_wake_cpu_us<=per_day_cpu_us&&
                    day_start_ms>0&&day_start_ms<=now&&now<day_end_ms&&day_end_ms<=JSON_SAFE_MAX&&
                    day_end_ms-day_start_ms<=86_400_000=>Some(per_day_cpu_us),
            _=>None,
        }
    }
}
/// Evidence from the reviewed local worker provider, NOT a remote mission
/// or capability flag. A platform probe must verify both the bounded worker
/// and the actual enforced cumulative limit. Unsupported remains None.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct CpuWorkerEvidence{
    pub platform:Platform,
    pub observed_at_ms:u64,
    pub valid_until_ms:u64,
    pub supply:CpuSupply,
    pub enforced_cpu_us:u64,
    pub single_process_contained:bool,
    pub memory_limit_enforced:bool,
    pub exact_stop_reap_supported:bool,
}
impl CpuWorkerEvidence{
    /// Bind genuine measured evidence to the independently configured
    /// immutable owner window. Never synthesize a physical idle sample
    /// from the owner's cap or treat the cap as a new allocation.
    pub fn with_mac_allocation(mut self,daily:u64,start:u64,end:u64)->Option<Self>{
        let CpuSupply::MeasuredIdle{idle_cpu_us}=self.supply else{return None;};
        if self.platform!=Platform::Macos||daily==0||daily>JSON_SAFE_MAX||
            daily<self.enforced_cpu_us||start==0||end<=start||end-start>86_400_000||
            self.observed_at_ms<start||self.valid_until_ms>end{return None;}
        self.supply=CpuSupply::MeasuredAllocated{idle_cpu_us,per_day_cpu_us:daily,day_start_ms:start,day_end_ms:end};
        Some(self)
    }
    /// The actual worker ceiling and per-wake policy are checked separately
    /// from the cumulative ledger ceiling, including on every claim/execute.
    pub fn supports(&self,required:u64)->bool{
        required>0&&required<=self.enforced_cpu_us&&match self.supply{
            CpuSupply::MeasuredIdle{idle_cpu_us}=>required<=idle_cpu_us,
            CpuSupply::MeasuredAllocated{idle_cpu_us,per_day_cpu_us,..}=>required<=idle_cpu_us&&required<=per_day_cpu_us,
            CpuSupply::OwnerAllocated{per_wake_cpu_us,per_day_cpu_us,..}=>required<=per_wake_cpu_us&&required<=per_day_cpu_us,
        }
    }
}
/// Project a verified provider into the existing CPU-profile path. For
/// allocated supply, the internal observations represent the configured
/// cumulative day ceiling, not physical idle or a single worker limit.
/// CpuTimeDevice retains its no-refill cumulative debit; the caller MUST
/// also enforce supports(required) and the exact original day window.
/// Do not publish these internal observations as measured idle.
pub fn cpu_inputs(platform:Platform,owner:ProfiledBudget<'_>,e:Option<CpuWorkerEvidence>,now:u64)
    ->Option<(ProfiledResources<'static>,ProfiledResources<'static>)>{
    let e=e?;
    if !matches!(platform,Platform::Macos|Platform::Android)||e.platform!=platform||
        owner.profile!=CPU_TIME_US_V1||owner.budget.ai_tokens!=0||
        !(1..=JSON_SAFE_MAX).contains(&owner.budget.compute_units)||
        !(1..=JSON_SAFE_MAX).contains(&now)||e.observed_at_ms==0||e.observed_at_ms>now||
        e.valid_until_ms<=now||e.valid_until_ms>JSON_SAFE_MAX||
        e.valid_until_ms-e.observed_at_ms>60_000||
        !(1..=JSON_SAFE_MAX).contains(&e.enforced_cpu_us)||
        !e.single_process_contained||!e.memory_limit_enforced||!e.exact_stop_reap_supported{
        return None;
    }
    let sample=|n|ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{
        compute:Some(Observation{availability:Availability::Available(n),
            observed_at_ms:e.observed_at_ms,expires_at_ms:e.valid_until_ms}),ai:None}};
    let ceiling=e.supply.ceiling(platform,now)?;
    match e.supply{
        CpuSupply::MeasuredIdle{..}=>Some((sample(ceiling),sample(e.enforced_cpu_us.min(owner.budget.compute_units)))),
        CpuSupply::OwnerAllocated{day_end_ms,..}|CpuSupply::MeasuredAllocated{day_end_ms,..}=>{
            // Never reinterpret a smaller current grant as a new day
            // allowance. Stop instead of shrinking/refilling the day sample.
            if e.valid_until_ms>day_end_ms||owner.budget.compute_units<ceiling{return None;}
            Some((sample(ceiling),sample(ceiling)))
        }
    }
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
        supply:CpuSupply::MeasuredIdle{idle_cpu_us:3_000_000},enforced_cpu_us:2_500_000,single_process_contained:true,
        memory_limit_enforced:true,exact_stop_reap_supported:true}}
    #[test]fn only_verified_same_unit_evidence_enters_existing_profile(){
        let (observed,enforced)=cpu_inputs(Platform::Macos,cap(),Some(e()),1000).unwrap();
        assert_eq!(observed.resources.compute.unwrap().availability,Availability::Available(3_000_000));
        assert_eq!(enforced.resources.compute.unwrap().availability,Availability::Available(2_000_000));
        assert!(cpu_time_v1_inputs(cap(),cap(),observed,enforced,1000).is_ok());
        assert_eq!(observed.resources.compute.unwrap().expires_at_ms,1100);
        assert_eq!(unverified_personal_cpu_inputs(),(Resources{compute:None,ai:None},Resources{compute:None,ai:None}));
    }
    #[test]fn android_allocated_is_distinct_from_measured_idle_and_bounded(){
        let a=CpuWorkerEvidence{platform:Platform::Android,
            supply:CpuSupply::OwnerAllocated{per_wake_cpu_us:1_000_000,per_day_cpu_us:2_000_000,day_start_ms:1,day_end_ms:1200},..e()};
        assert_eq!(a.supply.label(),"allocated");
        assert!(a.supports(1_000_000));assert!(!a.supports(1_000_001));
        assert!(a.supply.matches_window(1,1200));assert!(!a.supply.matches_window(1,1300));
        let (o,enforced)=cpu_inputs(Platform::Android,cap(),Some(a),1000).unwrap();
        assert_eq!(o.resources.compute.unwrap().availability,Availability::Available(2_000_000));
        assert_eq!(enforced.resources.compute.unwrap().availability,Availability::Available(2_000_000));
        assert!(cpu_inputs(Platform::Android,cap(),Some(CpuWorkerEvidence{platform:Platform::Android,..e()}),1000).is_none());
        assert!(cpu_inputs(Platform::Macos,cap(),Some(CpuWorkerEvidence{platform:Platform::Macos,..a}),1000).is_none());
        assert!(cpu_inputs(Platform::Android,cap(),Some(a),1200).is_none());
    }
    #[test]fn mac_measured_idle_and_cumulative_owner_window_remain_independent(){
        let daily=10_000_000;
        let owner=ProfiledBudget{profile:CPU_TIME_US_V1,budget:Budget{compute_units:daily,ai_tokens:0}};
        let ev=CpuWorkerEvidence{enforced_cpu_us:2_000_000,..e()}.with_mac_allocation(daily,1,1200).unwrap();
        assert!(ev.supports(2_000_000));assert!(!ev.supports(2_000_001));
        assert!(ev.supply.matches_window(1,1200));assert!(!ev.supply.matches_window(1,1201));
        let (obs,enforced)=cpu_inputs(Platform::Macos,owner,Some(ev),1000).unwrap();
        assert_eq!(obs.resources.compute.unwrap().availability,Availability::Available(daily));
        assert_eq!(enforced.resources.compute.unwrap().availability,Availability::Available(daily));
        assert!(cpu_inputs(Platform::Macos,cap(),Some(ev),1000).is_none());
        assert!(cpu_inputs(Platform::Macos,owner,Some(ev),1100).is_none());
        assert!(cpu_inputs(Platform::Android,owner,Some(CpuWorkerEvidence{platform:Platform::Android,..ev}),1000).is_none());
        let scarce=CpuWorkerEvidence{supply:CpuSupply::MeasuredIdle{idle_cpu_us:1_999_999},..e()}
            .with_mac_allocation(daily,1,1200).unwrap();
        assert!(!scarce.supports(2_000_000));
        assert!(e().with_mac_allocation(2_000_000,1,1200).is_none());
        assert!(e().with_mac_allocation(daily,1,1099).is_none());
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
