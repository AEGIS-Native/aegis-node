//! One clock for one job. The Hub orders the steps of a job by its own clock:
//! it refuses a signature from its future and one from before the start it
//! granted. So a process that works for the Hub lives in the Hub's time from
//! its first step to its last, up to two minutes away from this computer's
//! clock. More than that is a wrong clock, and a person must be told.
//! What this computer alone writes and reads stays in `local_now_ms`.
use crate::hub_binding::HUB_CLOCK_AHEAD_MS;
use std::sync::atomic::{AtomicI64,Ordering};
/// The Hub's time against ours, from one authenticated answer: the time the Hub
/// wrote, taken for the moment the answer was here. Its clock had passed that
/// by then, so we are never ahead of it, and behind by the way back only.
/// None: more than two minutes apart, or our own clock jumped while we asked.
pub fn hub_offset(sent:u64,hub:u64,received:u64)->Option<i64>{
    received.checked_sub(sent)?;
    let d=i64::try_from(hub).ok()?-i64::try_from(received).ok()?;
    (d.unsigned_abs()<=HUB_CLOCK_AHEAD_MS).then_some(d)
}
/// The start the Hub grants may come back faster than the first answer did and
/// then lies ahead of us, though it is the Hub's past: the later of the two
/// counts. Two minutes ahead is no way back, it is a wrong answer.
pub fn not_before_the_start(now:u64,granted:Option<u64>)->Option<u64>{
    let granted=granted?;
    (granted<=now.saturating_add(HUB_CLOCK_AHEAD_MS)).then_some(now.max(granted))
}
/// A host that runs for hours asks again now and then: Windows may have set the computer's clock meanwhile, often by a
/// little. An answer says where the difference lies: between `new` (its way back took no time) and `new` plus the whole
/// way there and back. What we have is kept only when it lies there; else the clock was moved and the answer counts.
/// No fixed number of seconds: one that was kept left us ahead of the Hub, and the Hub refuses work from its future.
pub fn followed(old:Option<i64>,new:i64,way_ms:u64)->i64{
    match old{Some(o) if o>=new&&o.abs_diff(new)<=way_ms=>o,_=>new}
}
const UNKNOWN:i64=i64::MIN;
static OFFSET_MS:AtomicI64=AtomicI64::new(UNKNOWN);
fn offset()->Option<i64>{Some(OFFSET_MS.load(Ordering::SeqCst)).filter(|v|*v!=UNKNOWN)}
/// This computer's own clock. 0 when it can not be read: every check refuses 0.
pub fn local_now_ms()->u64{
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()
        .and_then(|d|u64::try_from(d.as_millis()).ok()).unwrap_or(0)
}
/// A time of this computer's clock, as the Hub would write it. Our own until the
/// first answer was followed.
pub fn in_hub_time(local_ms:u64)->u64{
    if local_ms==0{return 0;}
    local_ms.checked_add_signed(offset().unwrap_or(0)).unwrap_or(0)
}
/// The Hub's time now.
pub fn now_ms()->u64{in_hub_time(local_now_ms())}
/// Follow one authenticated answer; `sent` and `received` are what `now_ms` said
/// then. False: the two clocks are too far apart, and nothing was changed.
pub fn follow(sent:u64,hub:u64,received:u64)->bool{
    let old=offset();let local=|t:u64|t.checked_add_signed(0i64.saturating_sub(old.unwrap_or(0))).unwrap_or(0);
    let Some(new)=hub_offset(local(sent),hub,local(received))else{return false;};
    OFFSET_MS.store(followed(old,new,received.saturating_sub(sent)),Ordering::SeqCst);true
}
/// The ledger was written last at this time, and we may now be a moment before it: an earlier process had a faster way
/// back, or the clock was just set. That is waited for, never jumped over: a few seconds. More is a clock that went
/// back, and the ledger says so.
pub fn until_past(last_ms:u64)->Option<std::time::Duration>{
    const MOMENT_MS:u64=5_000;
    last_ms.checked_sub(now_ms()).filter(|d|*d>0&&*d<=MOMENT_MS).map(std::time::Duration::from_millis)
}
/// Before a first connection nothing signed tells the time; the `Date` of any answer does, to the second. Only a clock
/// that is surely more than two minutes off is refused here, before a browser opens; the rest is measured afterwards.
pub fn surely_wrong(date_ms:u64,local_ms:u64)->bool{date_ms>0&&local_ms>0&&date_ms.abs_diff(local_ms)>HUB_CLOCK_AHEAD_MS+1_000}
/// Milliseconds since 1970 of a UTC calendar time.
pub fn utc_ms(year:u16,month:u16,day:u16,hour:u16,minute:u16,second:u16)->Option<u64>{
    if !(1970..=9999).contains(&year)||!(1..=12).contains(&month)||!(1..=31).contains(&day)||hour>23||minute>59||second>60{return None;}
    let (y,m)=if month>2{(u64::from(year),u64::from(month)-3)}else{(u64::from(year)-1,u64::from(month)+9)};
    let days=y*365+y/4-y/100+y/400+(m*153+2)/5+u64::from(day)-1;
    Some((days.checked_sub(719_468)?*86_400+u64::from(hour)*3_600+u64::from(minute)*60+u64::from(second))*1_000)
}
/// The Hub wrote this time, so its clock has passed it: forward to it, never back.
pub fn passed(hub_ms:u64){
    if let Some(d)=hub_ms.checked_sub(now_ms()).and_then(|d|i64::try_from(d).ok()){
        if d>0&&d.unsigned_abs()<=HUB_CLOCK_AHEAD_MS{OFFSET_MS.store(offset().unwrap_or(0).saturating_add(d),Ordering::SeqCst);}
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn the_time_of_the_hub_is_followed_up_to_two_minutes_and_never_overtaken(){
        let at=1_000_000_000u64;
        // The Hub looked 150 ms after we asked, the answer needed 40 ms back.
        let offset=|ahead:i64|hub_offset(at,at.checked_add_signed(150+ahead).unwrap(),at+190);
        for ahead in [0,1,-1,700,-700,1_500,-1_500,2_001,21_000,90_000,-90_000,119_000,-119_000]{assert_eq!(offset(ahead),Some(ahead-40),"{ahead}");}
        for ahead in [121_000,-121_000]{assert_eq!(offset(ahead),None,"{ahead}");}
        assert_eq!(hub_offset(at,at+5_000,at+5_040),Some(-40),"a slow way there says nothing about the way back");
        assert_eq!(hub_offset(at,at,at-1),None,"a clock that jumps while we ask");
    }
    #[test]fn a_start_that_came_back_faster_than_the_first_answer_is_not_from_the_future(){
        // The first answer needed 500 ms back, so we are 500 behind; the start needed 120.
        let hub=1_797_000_000_000u64;let now=hub+120-500;
        assert_eq!(not_before_the_start(now,Some(hub)),Some(hub));
        assert_eq!(not_before_the_start(now,Some(now-1)),Some(now),"never back");
        assert_eq!(not_before_the_start(now,Some(now+120_000)),Some(now+120_000));
        for bad in [Some(now+120_001),Some(u64::MAX),None]{assert_eq!(not_before_the_start(now,bad),None);}
    }
    #[test]fn a_later_answer_moves_forward_and_only_a_step_of_the_clock_moves_back(){
        assert_eq!(followed(None,-90_000,40),-90_000);
        assert_eq!(followed(Some(-90_000),-89_700,40),-89_700,"a faster way back");
        assert_eq!(followed(Some(-90_000),-90_800,900),-90_000,"a slower one, and its way says so");
        // Windows set the clock right while the host was running, by much or by a little (FORGE, slice 3).
        assert_eq!(followed(Some(-90_000),-60,190),-60);assert_eq!(followed(Some(-60),90_000,190),90_000);
        assert_eq!(followed(Some(1_500),-40,190),-40,"a second and a half, set right: we were ahead of the Hub");
        assert_eq!(followed(Some(-800),-840,30),-840,"even less than the way can explain");
    }
    #[test]fn a_date_is_read_and_only_a_surely_wrong_clock_is_refused(){
        assert_eq!(utc_ms(1970,1,1,0,0,0),Some(0));assert_eq!(utc_ms(2026,12,23,8,46,40),Some(1_798_015_600_000));
        assert_eq!(utc_ms(2024,2,29,23,59,59),Some(1_709_251_199_000));assert_eq!(utc_ms(2000,3,1,0,0,0),Some(951_868_800_000));
        for (y,m,d,h) in [(1969,1,1,0),(2026,0,1,0),(2026,13,1,0),(2026,1,0,0),(2026,1,1,24)]{assert_eq!(utc_ms(y,m,d,h,0,0),None);}
        let at=1_798_015_600_000u64;
        for off in [0u64,90_000,121_000]{assert!(!surely_wrong(at,at+off)&&!surely_wrong(at,at-off),"{off}");}
        for off in [121_001u64,3_600_000]{assert!(surely_wrong(at,at+off)&&surely_wrong(at,at-off),"{off}");}
        assert!(!surely_wrong(0,at)&&!surely_wrong(at,0));
    }
    // One test for the process-wide offset: tests share the process.
    #[test]fn a_process_lives_in_the_time_of_the_hub(){
        let near=|a:u64,b:u64|a.abs_diff(b)<1_000;
        let l=local_now_ms();assert!(l>0&&near(now_ms(),l));
        assert!(follow(l,l-90_000,l+100)&&near(now_ms(),l-90_100),"a computer 90 s ahead");
        assert!(near(in_hub_time(l),l-90_100));assert_eq!(in_hub_time(0),0);
        let n=now_ms();passed(n+400);assert!(now_ms()>=n+400);let n=now_ms();passed(n-5_000);assert!(now_ms()>=n,"never back");
        let n=now_ms();passed(n+500_000);assert!(near(now_ms(),n),"a wrong answer moves nothing");
        assert!(!follow(n,n+300_000,n+100)&&near(now_ms(),n),"too far apart changes nothing");
        let n=now_ms();assert!(follow(n-2_000,n-1_000,n)&&now_ms()>=n,"asked again: a slower way back changes nothing");
        let n=now_ms();assert!(follow(n-100,n-1_500,n)&&near(now_ms(),n-1_500),"the clock was set right by a little");
        let n=now_ms();assert!(follow(n,n+60_000,n)&&near(now_ms(),n+60_000),"the computer's clock was set back by a minute");
        let n=now_ms();assert!(until_past(n+4_000).is_some_and(|w|w.as_millis()>3_000&&w.as_millis()<=4_000)&&until_past(n+9_000).is_none()&&until_past(n).is_none()&&until_past(0).is_none());
        let (n,l)=(now_ms(),local_now_ms());assert!(follow(n,l,n)&&near(now_ms(),l));
    }
}
