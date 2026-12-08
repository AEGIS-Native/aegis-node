//! Bounded physical CPU observation, reusing the existing AEGIS OS
//! resource_check /proc/stat aggregate-counter method. No permission
//! elevation, alternative privileged source, capacity offer or scheduler.
//! Android devices which deny /proc/stat must return unavailable.
use std::{io::{BufRead,Read},time::{Duration,Instant}};
use aegis_node_core::admission::JSON_SAFE_MAX;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
struct Sample{ticks:[u64;8],at:u64}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct HostIdleObservation{
    observed_at_ms:u64,
    valid_until_ms:u64,
    idle_cpu_us:u64,
}
impl HostIdleObservation{
    pub fn observed_at_ms(&self)->u64{self.observed_at_ms}
    pub fn valid_until_ms(&self)->u64{self.valid_until_ms}
    pub fn idle_cpu_us(&self)->u64{self.idle_cpu_us}
}
fn parse(raw:&str,at:u64)->Option<Sample>{
    if !(1..=JSON_SAFE_MAX).contains(&at){return None;}
    let mut fields=raw.split_ascii_whitespace();
    if fields.next()!=Some("cpu"){return None;}
    let mut ticks=[0;8];
    let num=|s:&str|s.parse::<u64>().ok().filter(|n|*n<=JSON_SAFE_MAX);
    for n in &mut ticks{*n=num(fields.next()?)?;}
    for (i,n) in fields.enumerate(){if i>=2{return None;}num(n)?;}
    Some(Sample{ticks,at})
}
fn sample(clock:&mut impl FnMut()->u64)->Option<Sample>{
    let mut line=String::new();
    let mut reader=std::io::BufReader::new(std::fs::File::open("/proc/stat").ok()?.take(1025));
    let len=reader.read_line(&mut line).ok()?;
    if len==0||len>1024||!line.ends_with('\n'){return None;}
    parse(&line,clock())
}
fn interval(a:Sample,b:Sample,elapsed_ms:u64,hz:u64,now:u64)->Option<HostIdleObservation>{
    let wall=b.at.checked_sub(a.at)?;
    if !(100..=2000).contains(&elapsed_ms)||wall==0||wall.abs_diff(elapsed_ms)>100||
        hz==0||now<b.at||now-b.at>100{return None;}
    let mut d=[0u64;8];
    for i in 0..8{d[i]=b.ticks[i].checked_sub(a.ticks[i])?;}
    let total=d.iter().try_fold(0u64,|sum,x|sum.checked_add(*x))?;
    if total==0||total>JSON_SAFE_MAX{return None;}
    // Guest counters are not added twice; iowait is NOT idle.
    let idle=u64::try_from((d[3] as u128)*1_000_000/(hz as u128)).ok()?;
    if idle==0||idle>JSON_SAFE_MAX{return None;}
    let until=b.at.checked_add(2000).filter(|v|*v<=JSON_SAFE_MAX)?;
    Some(HostIdleObservation{observed_at_ms:a.at,valid_until_ms:until,idle_cpu_us:idle})
}
/// One bounded explicit observation with cancellation. It reports observed
/// historical aggregate idle CPU time only, not future guaranteed capacity,
/// actual worker containment or user consent. No polling loop outside this
/// one 1.5-second sample. Never use another privileged source on failure.
pub fn observe_host_idle(mut clock:impl FnMut()->u64,mut safe:impl FnMut()->bool)->Option<HostIdleObservation>{
    if !safe(){return None;}
    let start=Instant::now();
    let a=sample(&mut clock)?;
    for _ in 0..15{
        if !safe(){return None;}
        std::thread::sleep(Duration::from_millis(100));
    }
    if !safe(){return None;}
    let b=sample(&mut clock)?;
    let elapsed=u64::try_from(start.elapsed().as_millis()).ok()?;
    let hz=u64::try_from(unsafe{libc::sysconf(libc::_SC_CLK_TCK)}).ok()?;
    if !safe(){return None;}
    interval(a,b,elapsed,hz,clock())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn measured_idle_only_excludes_iowait_and_guest(){
        let a=parse("cpu 100 2 30 300 9 4 6 1 50 0",1000).unwrap();
        let b=parse("cpu 110 2 35 360 34 4 6 1 55 0",1200).unwrap();
        let o=interval(a,b,200,100,1201).unwrap();
        assert_eq!(o.idle_cpu_us,600_000);
        assert_eq!((o.observed_at_ms,o.valid_until_ms),(1000,3200));
    }
    #[test]fn unknown_or_regressed_or_stale_does_not_offer(){
        let a=parse("cpu 100 2 30 300 9 4 6 1",1000).unwrap();
        let b=parse("cpu 110 2 35 360 34 4 6 1",1200).unwrap();
        assert!(interval(b,a,200,100,1201).is_none());
        assert!(interval(a,b,1,100,1201).is_none());
        assert!(interval(a,b,200,0,1201).is_none());
        assert!(interval(a,b,200,100,1301).is_none());
        assert!(parse("cpu1 1 1 1 1 1 1 1 1",1000).is_none());
        assert!(parse("cpu 1 1 1",1000).is_none());
        assert!(observe_host_idle(||panic!("cancelled before read"),||false).is_none());
    }
}
