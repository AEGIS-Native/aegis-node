//! Read-only Mac OS observation boundary shared by the Swift host and
//! Rust preflight. Never evidence of worker containment or authorization.
use aegis_node_core::admission::JSON_SAFE_MAX;
use crate::{node_enrollment::Platform,platform_consent::PlatformSafety};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct MacObservation {
    idle_cpu_us:u64,
    free_bytes:u64,
    observed_at_ms:u64,
    valid_until_ms:u64,
}
impl MacObservation {
    /// Same-unit physical observations only. No owner cap or allocation
    /// may be substituted for measured idle. All clocks share wall time.
    pub fn checked(idle:u64,cpu_at:u64,cpu_until:u64,free:u64,min_free:u64,
        safety:PlatformSafety,now:u64)->Option<Self>{
        if safety.platform!=Platform::Macos||now==0||now>JSON_SAFE_MAX||
            idle==0||idle>JSON_SAFE_MAX||free<min_free||min_free==0||free>JSON_SAFE_MAX||
            [safety.execution_allowed,safety.owner_priority_clear,safety.power_thermal_safe,safety.local_stop_clear]
                .iter().any(|x|*x!=Some(true)){return None;}
        let fresh=|at:u64,until:u64|at>0&&at<=now&&now<until&&until<=JSON_SAFE_MAX&&until-at<=1000;
        if !fresh(cpu_at,cpu_until)||!fresh(safety.observed_at_ms,safety.valid_until_ms){return None;}
        Some(Self{idle_cpu_us:idle,free_bytes:free,observed_at_ms:cpu_at.min(safety.observed_at_ms),
            valid_until_ms:cpu_until.min(safety.valid_until_ms)})
    }
    pub fn idle_cpu_us(self)->u64{self.idle_cpu_us}
    pub fn free_bytes(self)->u64{self.free_bytes}
    pub fn observed_at_ms(self)->u64{self.observed_at_ms}
    pub fn valid_until_ms(self)->u64{self.valid_until_ms}
    pub fn is_current(self,now:u64)->bool{self.observed_at_ms<=now&&now<self.valid_until_ms}
}

/// In-process Swift diagnostic bridge. Zero means unavailable. Exact
/// measured idle value otherwise; not an offer, grant, reservation or proof.
/// No pointer, network, storage, side effect or automatic execution.
#[cfg(any(target_os="macos",test))]
#[no_mangle]
pub extern "C" fn aegis_node_macos_observation_v1(idle:u64,cpu_at:u64,cpu_until:u64,
    free:u64,min_free:u64,safety_at:u64,safety_until:u64,flags:u32,now:u64)->u64{
    // Four known affirmative bits only. Unknown/false never become true.
    if flags!=15{return 0;}
    let safety=PlatformSafety{platform:Platform::Macos,observed_at_ms:safety_at,valid_until_ms:safety_until,
        execution_allowed:Some(true),owner_priority_clear:Some(true),
        power_thermal_safe:Some(true),local_stop_clear:Some(true)};
    MacObservation::checked(idle,cpu_at,cpu_until,free,min_free,safety,now)
        .map_or(0,MacObservation::idle_cpu_us)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn ffi_rejects_invalid_stale_and_unsafe(){
        let f=|idle,ca,ce,free,min,sa,se,flags,now|
            aegis_node_macos_observation_v1(idle,ca,ce,free,min,sa,se,flags,now);
        assert_eq!(f(2_500_000,1000,2000,8192,4096,1100,2100,15,1200),2_500_000);
        assert_eq!(f(0,1000,2000,8192,4096,1100,2100,15,1200),0);
        assert_eq!(f(2_500_000,1000,2000,4095,4096,1100,2100,15,1200),0);
        assert_eq!(f(2_500_000,1000,2000,8192,0,1100,2100,15,1200),0);
        assert_eq!(f(2_500_000,1000,2000,8192,4096,1100,2100,7,1200),0);
        assert_eq!(f(2_500_000,1000,2000,8192,4096,1100,2100,31,1200),0);
        assert_eq!(f(2_500_000,1000,2000,8192,4096,1100,2100,15,2000),0);
        assert_eq!(f(2_500_000,1000,2000,8192,4096,1100,2100,15,1099),0);
        assert_eq!(f(2_500_000,1000,2001,8192,4096,1100,2100,15,1200),0);
        assert_eq!(f(JSON_SAFE_MAX+1,1000,2000,8192,4096,1100,2100,15,1200),0);
    }
}
