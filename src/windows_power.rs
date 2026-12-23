//! Windows power policy for continuous operation. Observation is not a
//! worker grant, measured CPU capacity, thermal proof or execution authority.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum PowerBlock { Unknown, CriticalBattery, AcRequired, BatteryRecovery, OwnerMinimum, PowerSaver }
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct PowerSample {
    ac:bool, battery:Option<u8>, critical:bool, saver:bool
}
impl PowerSample {
    fn decode(ac:u8,flags:u8,percent:u8,saver:u8)->Option<Self>{
        if ac>1||saver>1{return None;}
        let battery=if flags==128 {
            if percent!=255{return None;}
            None
        }else{
            if flags&!15!=0||percent>100{return None;}
            Some(percent)
        };
        Some(Self{ac:ac==1,battery,critical:flags&4!=0,saver:saver==1})
    }
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ContinuousPowerPolicy {
    pub require_ac:bool,
    pub owner_minimum_battery:Option<u8>,
    pub allow_power_saver:bool,
}
impl Default for ContinuousPowerPolicy {
    fn default()->Self{
        Self{require_ac:true,owner_minimum_battery:None,allow_power_saver:false}
    }
}
/// A process restart cannot clear a previously low battery. No cadence or
/// daily CPU cap is imposed here. Finite lease and actual job protection
/// remain independent requirements.
pub struct PowerRecovery { low:bool }
impl Default for PowerRecovery {fn default()->Self{Self{low:true}}}
impl PowerRecovery {
    pub fn check(&mut self,policy:ContinuousPowerPolicy,sample:Option<PowerSample>)->Result<(),PowerBlock>{
        let Some(s)=sample else{self.low=true;return Err(PowerBlock::Unknown);};
        if policy.owner_minimum_battery.is_some_and(|n|n>100){return Err(PowerBlock::Unknown);}
        if s.critical{self.low=true;return Err(PowerBlock::CriticalBattery);}
        if let Some(n)=s.battery{
            if n<=20{self.low=true;}else if n>=30{self.low=false;}
            if !s.ac&&self.low{return Err(PowerBlock::BatteryRecovery);}
            if policy.owner_minimum_battery.is_some_and(|min|n<min){return Err(PowerBlock::OwnerMinimum);}
        }else{
            self.low=true;
            // No battery plus absent AC is not evidence of a safe source.
            if !s.ac{return Err(PowerBlock::Unknown);}
        }
        if policy.require_ac&&!s.ac{return Err(PowerBlock::AcRequired);}
        if s.saver&&!policy.allow_power_saver{return Err(PowerBlock::PowerSaver);}
        Ok(())
    }
}
#[cfg(windows)]
pub fn observe()->Option<PowerSample>{
    // SYSTEM_POWER_STATUS (Windows 10+), six fields, no extrapolation.
    #[repr(C)]
    struct Native{ac:u8,flags:u8,percent:u8,saver:u8,life:u32,full:u32}
    #[link(name="kernel32")]
    extern "system"{fn GetSystemPowerStatus(s:*mut Native)->i32;}
    let mut s=Native{ac:255,flags:255,percent:255,saver:255,life:u32::MAX,full:u32::MAX};
    if unsafe{GetSystemPowerStatus(&mut s)}==0{return None;}
    PowerSample::decode(s.ac,s.flags,s.percent,s.saver)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn s(ac:u8,n:u8)->Option<PowerSample>{PowerSample::decode(ac,0,n,0)}
    #[test]fn default_has_no_extra_owner_minimum_and_accepts_ac_desktop(){
        let p=ContinuousPowerPolicy::default();
        assert_eq!(p.owner_minimum_battery,None);
        let mut r=PowerRecovery::default();
        assert_eq!(r.check(p,PowerSample::decode(1,128,255,0)),Ok(()));
        assert_eq!(r.check(ContinuousPowerPolicy{require_ac:false,..p},PowerSample::decode(0,128,255,0)),Err(PowerBlock::Unknown));
        assert_eq!(r.check(p,s(1,25)),Ok(()));
        assert_eq!(r.check(p,s(0,90)),Err(PowerBlock::AcRequired));
    }
    #[test]fn battery_latch_survives_restart_and_ac_does_not_erase_it(){
        let p=ContinuousPowerPolicy{require_ac:false,..Default::default()};
        let mut r=PowerRecovery::default();
        assert_eq!(r.check(p,s(0,29)),Err(PowerBlock::BatteryRecovery));
        assert_eq!(r.check(p,s(0,30)),Ok(()));
        assert_eq!(r.check(p,s(0,21)),Ok(()));
        assert_eq!(r.check(p,s(0,20)),Err(PowerBlock::BatteryRecovery));
        assert_eq!(r.check(p,s(1,25)),Ok(()));
        assert_eq!(r.check(p,s(0,25)),Err(PowerBlock::BatteryRecovery));
        assert_eq!(r.check(p,s(0,30)),Ok(()));
        assert_eq!(PowerRecovery::default().check(p,s(0,29)),Err(PowerBlock::BatteryRecovery));
    }
    #[test]fn unknown_critical_saver_and_stricter_owner_choice_deny(){
        let mut r=PowerRecovery::default();
        let p=ContinuousPowerPolicy::default();
        for bad in [PowerSample::decode(255,0,90,0),PowerSample::decode(1,255,90,0),
                    PowerSample::decode(1,0,255,0),PowerSample::decode(1,0,90,255)]{
            assert_eq!(r.check(p,bad),Err(PowerBlock::Unknown));
        }
        assert_eq!(r.check(p,PowerSample::decode(1,4,3,0)),Err(PowerBlock::CriticalBattery));
        assert_eq!(r.check(p,PowerSample::decode(1,0,90,1)),Err(PowerBlock::PowerSaver));
        let strict=ContinuousPowerPolicy{owner_minimum_battery:Some(80),..p};
        assert_eq!(r.check(strict,s(1,79)),Err(PowerBlock::OwnerMinimum));
        assert_eq!(r.check(strict,s(1,80)),Ok(()));
    }
}
