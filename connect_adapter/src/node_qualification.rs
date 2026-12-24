//! May this computer run jobs for this exact build? One rule for every platform
//! (docs/design/node-pairing-shared-v1.md 4A; dec 47755).
//!
//! A platform only MEASURES: it writes raw reports. The record is derived from
//! those raw bytes, and a stored record counts only while deriving it again
//! gives the same record. So there is one place that judges, and an edited
//! record or report is refused. No network, files, claim or execution here.
use aegis_node_core::admission::JSON_SAFE_MAX;
use serde::{Deserialize,Serialize};
use std::collections::BTreeSet;

pub const RECORD_SCHEMA:&str="aegis.node.qualification/v1";
pub const REPORT_SCHEMA:&str="aegis.node.qualification_report/v1";
/// Used while measuring, before the Hub has named its own maximum age.
pub const DEFAULT_MAX_AGE_MS:u64=2_592_000_000;
/// A permission older than this is not used to start a unit.
pub const PERMISSION_MAX_AGE_MS:u64=60_000;
const MAX_STOP_US:u64=1_000_000;
const MAX_YIELD_MS:u64=1_000;
const MAX_IMPACT_BP:u64=200;
const MAX_NOISE_BP:u64=100;
const MIN_PAIRS:usize=60;
const MIN_NOISE_PAIRS:usize=20;
const MIN_YIELDS:usize=20;
const WORK_US:u64=1_000_000;

#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Os{Linux,Macos,Android,Windows}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
pub enum Verdict{PASS,FAIL}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="SCREAMING_SNAKE_CASE")]
pub enum Reason{None,StopTooSlow,LimitNotEnforced,ForegroundImpact,YieldTooSlow,MeasurementFailed}

/// What this computer and this package are right now. `host_id` never leaves it.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Here{pub platform:Os,pub build_manifest_sha256:String,pub method:String,pub host_id:String,
    pub processors:u32,pub os_build:String}

/// One measuring run. Slowdowns are basis points of one pair; negative = faster.
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report{
    pub schema:String,pub platform:Os,pub build_manifest_sha256:String,pub method:String,pub host_id:String,
    pub processors:u32,pub rate_bp:u32,pub os_build:String,pub measured_at_ms:u64,
    /// false = the computer was too busy, or a step did not finish.
    pub completed:bool,
    /// false = a unit was seen to use more than its limit.
    pub limit_enforced:bool,
    /// Worst time from the stop decision to the reaped unit, polling included.
    pub observe_stop_us:u64,
    /// Worst CPU use counted after the limit was reached.
    pub burst_accounting_us:u64,
    pub slowdown_one_thread_bp:Vec<i32>,pub slowdown_half_threads_bp:Vec<i32>,pub noise_bp:Vec<i32>,
    pub yield_ms:Vec<u32>,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record{
    pub schema:String,pub platform:Os,pub build_manifest_sha256:String,pub method:String,pub host_id:String,
    pub processors:u32,pub rate_basis_points:u64,pub os_build:String,pub report_sha256:Vec<String>,
    pub oldest_measured_at_ms:u64,pub newest_measured_at_ms:u64,pub expires_at_ms:u64,
    pub observe_stop_us:u64,pub burst_accounting_us:u64,pub stop_margin_us:u64,pub minimum_reservation_us:u64,
    pub foreground_impact_bp:u64,pub foreground_noise_bp:u64,pub yield_latency_ms:u64,pub foreground_pairs:u64,
    pub result:Verdict,pub reason:Reason,
}
/// The optional object in identity.node.capacity.report: device health that the
/// owner sees. No host id and no raw report.
#[derive(Debug,Clone,PartialEq,Eq,Serialize)]
pub struct Health{
    pub build_manifest_sha256:String,pub method:String,pub result:Verdict,pub reason:Reason,
    pub processors:u32,pub minimum_reservation_us:u64,pub foreground_impact_bp:u64,pub yield_latency_ms:u64,
    pub oldest_measured_at_ms:u64,pub newest_measured_at_ms:u64,pub expires_at_ms:u64,pub qualification_sha256:String,
}
/// Why this computer accepts no job. Every value is one sentence in the shell.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Blocked{
    /// No record, an unreadable or changed one, or another build, computer,
    /// processor count or system version: measure again.
    NotMeasured,
    Expired,
    Failed(Reason),
    /// No answer from the Hub that is fresh and about this build.
    NoPermission,
    /// The Hub refused, with its own reason.
    Refused(HubReason),
    /// The unit needs less CPU time than this computer's measured minimum.
    UnitTooSmall,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Deserialize)]
#[serde(rename_all="SCREAMING_SNAKE_CASE")]
pub enum HubReason{None,BuildUnknown,BuildStopped,PlatformMismatch,QualificationMissing,
    QualificationFailed,QualificationExpired,OwnerStop,OwnerPaused}
/// `job_permission` in identity.node.status, present only when the node names
/// its own build in the request.
#[derive(Debug,Clone,PartialEq,Eq,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobPermission{
    pub build_manifest_sha256:String,pub allowed:bool,pub reason:HubReason,
    pub policy_seq:Option<u64>,pub qualification_max_age_ms:Option<u64>,pub checked_at_ms:u64,
}

fn hash(s:&str)->bool{s.len()==64&&s.bytes().all(crate::node_enrollment::lower_hex)&&s.bytes().any(|b|b!=b'0')}
fn time(v:u64)->bool{v>0&&v<=JSON_SAFE_MAX}
impl Here{
    fn valid(&self)->bool{
        hash(&self.build_manifest_sha256)&&hash(&self.host_id)&&(1..=64).contains(&self.processors)&&
        (1..=64).contains(&self.os_build.len())&&self.os_build.bytes().all(|b|(b' '..=b'~').contains(&b))&&
        (1..=64).contains(&self.method.len())&&
        self.method.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||matches!(b,b'-'|b'/'|b'.'))
    }
}
fn median(mut v:Vec<i32>)->Option<i64>{
    if v.is_empty(){return None;}
    v.sort_unstable();let n=v.len();
    Some(if n%2==1{i64::from(v[n/2])}else{(i64::from(v[n/2-1])+i64::from(v[n/2])).div_euclid(2)})
}
/// The files a package must name in BUILD-MANIFEST.json: what runs, what works and what measured.
pub const PACKAGE_FILES:[&str;3]=["aegis-node-windows-host.exe","aegis-node-cpu-worker.exe","qualify_cpu.exe"];
/// The build is the manifest's hash only when the files beside it are the ones it names: a permission for a build
/// must not cover another program under the same manifest. Returns the worker's hash.
pub fn package_is_its_manifest(manifest_raw:&[u8],file_sha256:impl Fn(&str)->Option<String>)->Option<String>{
    let v:serde_json::Value=serde_json::from_slice(manifest_raw).ok()?;
    let named=|f:&str|v["sha256"][f].as_str().filter(|h|hash(h)).map(str::to_owned);
    PACKAGE_FILES.iter().all(|f|named(f).is_some()&&named(f)==file_sha256(f)).then(||named(PACKAGE_FILES[1]))?
}
/// True for a report of a run that never began, because the computer was busy with other work. It says nothing
/// about this computer and may be taken again. A run that began and did not finish is a result and is kept.
pub fn never_began(raw:&[u8])->bool{
    serde_json::from_slice::<Report>(raw).is_ok_and(|r|!r.completed&&r.limit_enforced&&r.observe_stop_us==0&&
        r.slowdown_one_thread_bp.is_empty()&&r.slowdown_half_threads_bp.is_empty()&&r.noise_bp.is_empty()&&r.yield_ms.is_empty())
}
/// Five runs in a row are one measurement. When the computer was too busy for it (`MeasurementFailed`, no word about the computer
/// itself), this many of the oldest runs go, and the row goes on behind them: every run up to the last one that did not finish, else
/// the oldest one. 0: the measurement stands, good or bad. The same five in a row as after measuring all of it again.
pub fn runs_to_drop(raw:&[Vec<u8>],here:&Here,now:u64,digest:impl Fn(&[u8])->[u8;32])->usize{
    if !derive(raw,here,now,DEFAULT_MAX_AGE_MS,digest).is_some_and(|r|r.reason==Reason::MeasurementFailed){return 0;}
    raw.iter().rposition(|b|serde_json::from_slice::<Report>(b).map_or(true,|r|!r.completed||r.observe_stop_us==0)).map_or(1,|i|i+1)
}
/// Judges raw reports. None = these bytes are not a measurement of this build
/// on this computer; a measurement that went badly is a FAIL record.
pub fn derive(raw:&[Vec<u8>],here:&Here,now:u64,max_age_ms:u64,digest:impl Fn(&[u8])->[u8;32])->Option<Record>{
    if !here.valid()||!(5..=64).contains(&raw.len())||!time(now)||!time(max_age_ms){return None;}
    let mut hashes=BTreeSet::new();let mut times=BTreeSet::new();
    let (mut stop,mut burst)=(0u64,0u64);let (mut enforced,mut completed)=(true,true);
    let (mut one,mut half,mut noise,mut yields)=(vec![],vec![],vec![],vec![]);
    let mut rate=None;
    for bytes in raw{
        if bytes.len()>65_536{return None;}
        let r:Report=serde_json::from_slice(bytes).ok()?;
        if r.schema!=REPORT_SCHEMA||r.platform!=here.platform||r.build_manifest_sha256!=here.build_manifest_sha256||
            r.method!=here.method||r.host_id!=here.host_id||r.processors!=here.processors||r.os_build!=here.os_build||
            !time(r.measured_at_ms)||r.measured_at_ms>now||!times.insert(r.measured_at_ms)||
            r.observe_stop_us>JSON_SAFE_MAX||r.burst_accounting_us>JSON_SAFE_MAX||
            !hashes.insert(crate::node_pop::hex(&digest(bytes))){return None;}
        if *rate.get_or_insert(r.rate_bp)!=r.rate_bp{return None;}
        enforced&=r.limit_enforced;completed&=r.completed&&r.observe_stop_us>0;
        stop=stop.max(r.observe_stop_us);burst=burst.max(r.burst_accounting_us);
        one.extend(r.slowdown_one_thread_bp);half.extend(r.slowdown_half_threads_bp);
        noise.extend(r.noise_bp);yields.extend(r.yield_ms);
    }
    let rate=rate?;
    if !(1..=10_000).contains(&rate){return None;}
    // Twice the worst value seen, for every processor the unit could use.
    let observe_stop_us=stop.checked_mul(2)?;let burst_accounting_us=burst.checked_mul(2)?;
    let stop_margin_us=observe_stop_us.checked_mul(u64::from(here.processors))?.checked_add(burst_accounting_us)?.max(1_000_000);
    let minimum_reservation_us=stop_margin_us.checked_add(WORK_US).filter(|v|time(*v))?;
    let pairs=one.len().min(half.len());
    completed&=pairs>=MIN_PAIRS&&noise.len()>=MIN_NOISE_PAIRS&&yields.len()>=MIN_YIELDS;
    let slower=|v|median(v).unwrap_or(0).max(0).unsigned_abs();
    let foreground_impact_bp=slower(one).max(slower(half));
    let foreground_noise_bp=median(noise).unwrap_or(0).unsigned_abs();
    let yield_latency_ms=u64::from(yields.into_iter().max().unwrap_or(0));
    let reason=if !enforced{Reason::LimitNotEnforced}
        else if !completed||foreground_noise_bp>MAX_NOISE_BP{Reason::MeasurementFailed}
        else if stop>MAX_STOP_US{Reason::StopTooSlow}
        else if yield_latency_ms>MAX_YIELD_MS{Reason::YieldTooSlow}
        else if foreground_impact_bp>MAX_IMPACT_BP{Reason::ForegroundImpact}
        else{Reason::None};
    let oldest=*times.first()?;
    Some(Record{schema:RECORD_SCHEMA.into(),platform:here.platform,build_manifest_sha256:here.build_manifest_sha256.clone(),
        method:here.method.clone(),host_id:here.host_id.clone(),processors:here.processors,rate_basis_points:u64::from(rate),os_build:here.os_build.clone(),
        report_sha256:hashes.into_iter().collect(),oldest_measured_at_ms:oldest,newest_measured_at_ms:*times.last()?,
        expires_at_ms:oldest.checked_add(max_age_ms).filter(|v|time(*v))?,
        observe_stop_us,burst_accounting_us,stop_margin_us,minimum_reservation_us,
        foreground_impact_bp,foreground_noise_bp,yield_latency_ms,foreground_pairs:pairs as u64,
        result:if reason==Reason::None{Verdict::PASS}else{Verdict::FAIL},reason})
}
/// A stored record that still describes this computer and this build. It may be
/// a FAIL or expired: the owner sees that as device health.
pub struct Stored{record:Record,sha256:String}
impl Stored{
    pub fn open(record_raw:&[u8],reports:&[Vec<u8>],here:&Here,now:u64,digest:impl Fn(&[u8])->[u8;32]+Copy)->Option<Self>{
        if record_raw.is_empty()||record_raw.len()>16_384{return None;}
        let record:Record=serde_json::from_slice(record_raw).ok()?;
        let age=record.expires_at_ms.checked_sub(record.oldest_measured_at_ms)?;
        if derive(reports,here,now,age,digest)?!=record{return None;}
        Some(Self{record,sha256:crate::node_pop::hex(&digest(record_raw))})
    }
    pub fn health(&self)->Health{
        let r=&self.record;
        Health{build_manifest_sha256:r.build_manifest_sha256.clone(),method:r.method.clone(),result:r.result,reason:r.reason,
            processors:r.processors,minimum_reservation_us:r.minimum_reservation_us,foreground_impact_bp:r.foreground_impact_bp,
            yield_latency_ms:r.yield_latency_ms,oldest_measured_at_ms:r.oldest_measured_at_ms,
            newest_measured_at_ms:r.newest_measured_at_ms,expires_at_ms:r.expires_at_ms,qualification_sha256:self.sha256.clone()}
    }
    pub fn record(&self)->&Record{&self.record}
    /// The measurement is written in this computer's own time, and the hash stays the one of what was written. A host
    /// that lives in another clock's time reads its times in that clock.
    pub fn in_the_time_of(mut self,clock:impl Fn(u64)->u64)->Self{
        let r=&mut self.record;
        for t in [&mut r.oldest_measured_at_ms,&mut r.newest_measured_at_ms,&mut r.expires_at_ms]{*t=clock(*t);}
        self
    }
    /// The computer's own check. A lower age on the Hub reaches stored records.
    fn local(&self,now:u64,hub_max_age_ms:Option<u64>)->Result<u64,Blocked>{
        let r=&self.record;
        if r.result!=Verdict::PASS||r.reason!=Reason::None{return Err(Blocked::Failed(r.reason));}
        let end=hub_max_age_ms.map_or(r.expires_at_ms,|age|r.expires_at_ms.min(r.oldest_measured_at_ms.saturating_add(age)));
        if now<r.newest_measured_at_ms||now>=end{return Err(Blocked::Expired);}
        Ok(end)
    }
}
/// Proof that both checks passed for this build. Only `may_run` makes one.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Cleared{until_ms:u64,build_manifest_sha256:String,minimum_reservation_us:u64}
impl Cleared{
    pub fn until_ms(&self)->u64{self.until_ms}
    pub fn build_manifest_sha256(&self)->&str{&self.build_manifest_sha256}
    /// A unit smaller than the measured stop margin could be charged wrongly.
    pub fn takes(&self,required_cpu_us:u64,now:u64)->bool{
        now<self.until_ms&&required_cpu_us>=self.minimum_reservation_us
    }
}
/// Call before every claim. The Hub can only refuse: it never lifts a local
/// block. `asked_at_ms` is this computer's clock when the status was requested.
pub fn may_run(stored:Option<&Stored>,permission:Option<&JobPermission>,asked_at_ms:u64,now:u64)->Result<Cleared,Blocked>{
    let s=stored.ok_or(Blocked::NotMeasured)?;
    s.local(now,None)?;
    let p=permission.filter(|p|p.build_manifest_sha256==s.record.build_manifest_sha256&&time(p.checked_at_ms)&&
        asked_at_ms>0&&asked_at_ms<=now&&now-asked_at_ms<PERMISSION_MAX_AGE_MS).ok_or(Blocked::NoPermission)?;
    if !p.allowed{return Err(if p.reason==HubReason::None{Blocked::NoPermission}else{Blocked::Refused(p.reason)});}
    if p.reason!=HubReason::None||p.policy_seq.is_none_or(|v|!time(v)){return Err(Blocked::NoPermission);}
    let age=p.qualification_max_age_ms.filter(|v|time(*v)).ok_or(Blocked::NoPermission)?;
    let end=s.local(now,Some(age))?;
    Ok(Cleared{until_ms:end.min(asked_at_ms.saturating_add(PERMISSION_MAX_AGE_MS)),
        build_manifest_sha256:s.record.build_manifest_sha256.clone(),minimum_reservation_us:s.record.minimum_reservation_us})
}
/// The one gate before a claim: this computer and the Hub clear the exact
/// build now, and the unit is at least the measured minimum. Every path that
/// could claim calls this (or `claim_when_cleared`).
pub fn cleared_for(stored:Option<&Stored>,permission:Option<&JobPermission>,asked_at_ms:u64,now:u64,
    required_cpu_us:u64)->Result<Cleared,Blocked>{
    let cleared=may_run(stored,permission,asked_at_ms,now)?;
    if !cleared.takes(required_cpu_us,now){
        return Err(if now<cleared.until_ms{Blocked::UnitTooSmall}else{Blocked::Expired});
    }
    Ok(cleared)
}
/// The only way to a claim: `claim` runs only when `cleared_for` passes.
/// Returns what `claim` returned.
pub fn claim_when_cleared(stored:Option<&Stored>,permission:Option<&JobPermission>,asked_at_ms:u64,now:u64,
    required_cpu_us:u64,claim:impl FnOnce()->bool)->Result<bool,Blocked>{
    cleared_for(stored,permission,asked_at_ms,now,required_cpu_us)?;
    Ok(claim())
}
impl Blocked{
    /// One stable code per outcome; the shell shows one plain sentence for each.
    pub fn code(self)->&'static str{
        match self{
            Self::NotMeasured=>"not_measured",
            Self::Expired=>"qualification_expired",
            Self::Failed(Reason::None)=>"qualification_failed",
            Self::Failed(Reason::StopTooSlow)=>"qualification_failed_stop_too_slow",
            Self::Failed(Reason::LimitNotEnforced)=>"qualification_failed_limit_not_enforced",
            Self::Failed(Reason::ForegroundImpact)=>"qualification_failed_foreground_impact",
            Self::Failed(Reason::YieldTooSlow)=>"qualification_failed_yield_too_slow",
            Self::Failed(Reason::MeasurementFailed)=>"qualification_measurement_failed",
            Self::NoPermission=>"no_permission",
            Self::Refused(HubReason::None)=>"hub_refused",
            Self::Refused(HubReason::BuildUnknown)=>"hub_build_unknown",
            Self::Refused(HubReason::BuildStopped)=>"hub_build_stopped",
            Self::Refused(HubReason::PlatformMismatch)=>"hub_platform_mismatch",
            Self::Refused(HubReason::QualificationMissing)=>"hub_qualification_missing",
            Self::Refused(HubReason::QualificationFailed)=>"hub_qualification_failed",
            Self::Refused(HubReason::QualificationExpired)=>"hub_qualification_expired",
            Self::Refused(HubReason::OwnerStop)=>"hub_owner_stop",
            Self::Refused(HubReason::OwnerPaused)=>"hub_owner_paused",
            Self::UnitTooSmall=>"unit_below_measured_minimum",
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    // Stands in for the platform's SHA-256: any change of a byte changes it.
    fn d(b:&[u8])->[u8;32]{
        let mut out=[0u8;32];
        for (i,o) in out.iter_mut().enumerate(){
            let mut h=0xcbf29ce484222325u64^(i as u64+1);
            for v in b{h=(h^u64::from(*v)).wrapping_mul(0x100000001b3);}
            *o=(h>>32) as u8;
        }
        out
    }
    fn here()->Here{Here{platform:Os::Windows,build_manifest_sha256:"a".repeat(64),method:"windows-job-object/v2".into(),
        host_id:"b".repeat(64),processors:4,os_build:"10.0.20348".into()}}
    fn reports(edit:impl Fn(usize,&mut Report))->Vec<Vec<u8>>{
        (0..5).map(|i|{let h=here();let mut r=Report{schema:REPORT_SCHEMA.into(),platform:h.platform,
            build_manifest_sha256:h.build_manifest_sha256,method:h.method,host_id:h.host_id,processors:4,rate_bp:5000,os_build:h.os_build,
            measured_at_ms:1000+i as u64,completed:true,limit_enforced:true,observe_stop_us:100_000+i as u64,burst_accounting_us:15_000,
            slowdown_one_thread_bp:vec![-10,20,30,40,20,10,20,30,15,25,20,20],slowdown_half_threads_bp:vec![100;12],
            noise_bp:vec![-20,5,10,30],yield_ms:vec![300,400,500,600]};edit(i,&mut r);serde_json::to_vec(&r).unwrap()}).collect()
    }
    fn stored(raw:&[Vec<u8>])->Stored{
        let r=derive(raw,&here(),2000,10_000,d).unwrap();
        Stored::open(&serde_json::to_vec(&r).unwrap(),raw,&here(),2000,d).unwrap()
    }
    fn permission()->JobPermission{JobPermission{build_manifest_sha256:"a".repeat(64),allowed:true,reason:HubReason::None,
        policy_seq:Some(1),qualification_max_age_ms:Some(10_000),checked_at_ms:1}}
    #[test]fn a_computer_whose_clock_is_ahead_can_use_its_measurement_at_once(){
        // Measured 1000..1004 by its own clock, which is 900 ahead of the Hub's; now it is 110 there.
        let s=stored(&reports(|_,_|{}));let sha=s.health().qualification_sha256;
        assert_eq!(may_run(Some(&s),Some(&permission()),100,110),Err(Blocked::Expired),"in two clocks");
        let s=s.in_the_time_of(|t|t-900);
        assert!(may_run(Some(&s),Some(&permission()),100,110).is_ok());
        let h=s.health();assert_eq!((h.oldest_measured_at_ms,h.newest_measured_at_ms,h.expires_at_ms),(100,104,10_100));
        assert_eq!(h.qualification_sha256,sha,"still the same record");
    }
    #[test]fn a_good_measurement_gives_the_existing_reservation_formula(){
        let r=derive(&reports(|_,_|{}),&here(),2000,10_000,d).unwrap();
        assert_eq!((r.result,r.reason),(Verdict::PASS,Reason::None));
        assert_eq!((r.observe_stop_us,r.burst_accounting_us),(200_008,30_000));
        assert_eq!((r.stop_margin_us,r.minimum_reservation_us),(1_000_000,2_000_000));
        assert_eq!(r.rate_basis_points,5000);
        assert_eq!((r.foreground_impact_bp,r.foreground_pairs,r.yield_latency_ms),(100,60,600));
        assert_eq!((r.oldest_measured_at_ms,r.newest_measured_at_ms,r.expires_at_ms),(1000,1004,11_000));
        // the 12-10 Windows VM: 4 processors, 4,074,846 us
        let vm=derive(&reports(|_,r|{r.observe_stop_us=375_678;r.burst_accounting_us=34_711;}),&here(),2000,10_000,d).unwrap();
        assert_eq!(vm.minimum_reservation_us,4_074_846);
    }
    /// Seen on a PC (12-23): a browser that opened spoilt one run of five, and all five were measured again.
    #[test]fn a_busy_moment_costs_its_own_runs_and_not_all_five(){
        let drop=|e:fn(usize,&mut Report)|runs_to_drop(&reports(e),&here(),2000,d);
        assert_eq!(drop(|_,_|{}),0);
        assert_eq!(drop(|i,r|if i==0{r.completed=false}),1);
        assert_eq!(drop(|i,r|if i==0||i==3{r.completed=false}),4,"nothing before a run that did not finish");
        assert_eq!(drop(|i,r|if i==4{r.completed=false}),5);
        assert_eq!(drop(|_,r|r.noise_bp=vec![-101;4]),1,"noise: the oldest one goes");
        // What it says about the computer itself is a result, and stays one.
        assert_eq!(drop(|i,r|if i==4{r.observe_stop_us=1_000_001}),0);
        assert_eq!(drop(|_,r|r.slowdown_half_threads_bp=vec![201;12]),0);
        assert_eq!(drop(|i,r|if i==3{r.limit_enforced=false;r.completed=false}),0);
    }
    #[test]fn every_bad_measurement_fails_with_its_reason(){
        let why=|e:fn(usize,&mut Report)|{let r=derive(&reports(e),&here(),2000,10_000,d).unwrap();
            assert_eq!(r.result==Verdict::PASS,r.reason==Reason::None);r.reason};
        assert_eq!(why(|i,r|if i==3{r.limit_enforced=false;r.completed=false}),Reason::LimitNotEnforced);
        assert_eq!(why(|i,r|if i==3{r.completed=false}),Reason::MeasurementFailed);
        assert_eq!(why(|_,r|r.noise_bp=vec![-101;4]),Reason::MeasurementFailed);
        assert_eq!(why(|_,r|r.noise_bp=vec![1;3]),Reason::MeasurementFailed);
        assert_eq!(why(|i,r|if i==0{r.slowdown_half_threads_bp.pop();}),Reason::MeasurementFailed);
        assert_eq!(why(|i,r|if i==0{r.yield_ms.pop();}),Reason::MeasurementFailed);
        assert_eq!(why(|i,r|if i==4{r.observe_stop_us=1_000_001}),Reason::StopTooSlow);
        assert_eq!(why(|i,r|if i==4{r.yield_ms[0]=1001}),Reason::YieldTooSlow);
        assert_eq!(why(|_,r|r.slowdown_half_threads_bp=vec![201;12]),Reason::ForegroundImpact);
        assert_eq!(why(|_,r|r.slowdown_one_thread_bp=vec![201;12]),Reason::ForegroundImpact);
        assert_eq!(why(|_,r|r.slowdown_half_threads_bp=vec![200;12]),Reason::None);
    }
    #[test]fn reports_of_another_build_or_computer_are_not_a_measurement(){
        let no=|e:fn(usize,&mut Report)|assert!(derive(&reports(e),&here(),2000,10_000,d).is_none());
        no(|i,r|if i==1{r.build_manifest_sha256="c".repeat(64)});no(|i,r|if i==1{r.host_id="c".repeat(64)});
        no(|i,r|if i==1{r.processors=8});no(|i,r|if i==1{r.os_build="10.0.1".into()});no(|i,r|if i==1{r.platform=Os::Linux});
        no(|i,r|if i==1{r.method="other/v1".into()});no(|i,r|if i==1{r.rate_bp=4000});no(|i,r|if i==1{r.measured_at_ms=1000});no(|i,r|if i==1{r.measured_at_ms=2001});
        no(|i,r|if i==1{r.schema="x".into()});
        let all=reports(|_,_|{});
        assert!(derive(&all[..4],&here(),2000,10_000,d).is_none(),"four reports are too few");
        let mut extra=all.clone();extra[0]=[&extra[0][..extra[0].len()-1],br#","note":1}"#].concat();
        assert!(derive(&extra,&here(),2000,10_000,d).is_none(),"unknown field");
    }
    #[test]fn a_stored_record_must_come_from_its_reports(){
        let raw=reports(|_,_|{});let r=derive(&raw,&here(),2000,10_000,d).unwrap();
        let open=|r:&Record,raw:&[Vec<u8>],h:&Here|Stored::open(&serde_json::to_vec(r).unwrap(),raw,h,2000,d).is_some();
        assert!(open(&r,&raw,&here()));
        let mut x=r.clone();x.minimum_reservation_us=1;assert!(!open(&x,&raw,&here()));
        let failed=reports(|_,r|r.limit_enforced=false);let mut x=derive(&failed,&here(),2000,10_000,d).unwrap();
        assert!(open(&x,&failed,&here()),"a FAIL is still device health");
        x.result=Verdict::PASS;x.reason=Reason::None;assert!(!open(&x,&failed,&here()),"an edited verdict is refused");
        assert!(!open(&r,&failed,&here()));
        for h in [Here{processors:8,..here()},Here{os_build:"10.0.1".into(),..here()},
            Here{host_id:"c".repeat(64),..here()},Here{build_manifest_sha256:"c".repeat(64),..here()}]{assert!(!open(&r,&raw,&h));}
    }
    #[test]fn a_job_needs_this_computer_and_the_hub(){
        let raw=reports(|_,_|{});let s=stored(&raw);let ok=permission();
        let c=may_run(Some(&s),Some(&ok),1990,2000).unwrap();
        assert!(c.takes(2_000_000,2000)&&!c.takes(1_999_999,2000)&&!c.takes(2_000_000,c.until_ms()));
        assert_eq!(may_run(None,Some(&ok),1990,2000),Err(Blocked::NotMeasured));
        assert_eq!(may_run(Some(&s),None,1990,2000),Err(Blocked::NoPermission));
        let with=|e:fn(&mut JobPermission)|{let mut p=permission();e(&mut p);may_run(Some(&s),Some(&p),1990,2000)};
        assert_eq!(with(|p|p.build_manifest_sha256="c".repeat(64)),Err(Blocked::NoPermission));
        assert_eq!(with(|p|{p.allowed=false;p.reason=HubReason::BuildStopped}),Err(Blocked::Refused(HubReason::BuildStopped)));
        assert_eq!(with(|p|p.reason=HubReason::OwnerStop),Err(Blocked::NoPermission),"allowed with a reason is not a yes");
        assert_eq!(with(|p|p.policy_seq=None),Err(Blocked::NoPermission));
        assert_eq!(with(|p|p.qualification_max_age_ms=None),Err(Blocked::NoPermission));
        assert_eq!(with(|p|p.qualification_max_age_ms=Some(900)),Err(Blocked::Expired),"a lower age reaches stored records");
        assert_eq!(may_run(Some(&s),Some(&ok),2001,2000),Err(Blocked::NoPermission),"asked in the future");
        assert_eq!(may_run(Some(&s),Some(&ok),1990,11_000),Err(Blocked::Expired));
        let failed=stored(&reports(|_,r|r.yield_ms[0]=5000));
        assert_eq!(may_run(Some(&failed),Some(&ok),1990,2000),Err(Blocked::Failed(Reason::YieldTooSlow)),"the Hub cannot lift a local block");
    }
    #[test]fn an_old_permission_does_not_start_a_unit(){
        let raw=reports(|_,_|{});
        let r=derive(&raw,&here(),2000,1_000_000,d).unwrap();let s=Stored::open(&serde_json::to_vec(&r).unwrap(),&raw,&here(),2000,d).unwrap();
        let mut p=permission();p.qualification_max_age_ms=Some(1_000_000);
        assert!(may_run(Some(&s),Some(&p),2000,61_999).is_ok());
        assert_eq!(may_run(Some(&s),Some(&p),2000,62_000),Err(Blocked::NoPermission));
    }
    #[test]fn the_hub_never_receives_the_host_id(){
        let raw=reports(|_,_|{});let s=stored(&raw);let v=serde_json::to_value(s.health()).unwrap();
        let mut keys:Vec<_>=v.as_object().unwrap().keys().cloned().collect();keys.sort();
        assert_eq!(keys,["build_manifest_sha256","expires_at_ms","foreground_impact_bp","method","minimum_reservation_us",
            "newest_measured_at_ms","oldest_measured_at_ms","processors","qualification_sha256","reason","result","yield_latency_ms"]);
        assert!(!v.to_string().contains(&"b".repeat(64)));assert_eq!(v["reason"],"NONE");
        let r=serde_json::to_value(s.record()).unwrap();assert_eq!((r["platform"].as_str(),r["result"].as_str()),(Some("windows"),Some("PASS")));
    }
    // Counts the claims that reach the wire fake: the only way to one is claim_when_cleared.
    #[test]fn no_claim_unless_this_computer_and_the_hub_clear_it(){
        let raw=reports(|_,_|{});let s=stored(&raw);let ok=permission();
        let claims=|stored:Option<&Stored>,p:Option<&JobPermission>,asked:u64,now:u64,cpu:u64|{
            let mut n=0u32;
            let r=claim_when_cleared(stored,p,asked,now,cpu,||{n+=1;true});
            (r,n)
        };
        assert_eq!(claims(Some(&s),Some(&ok),1990,2000,2_000_000),(Ok(true),1),"all good: exactly one claim");
        assert_eq!(claims(None,Some(&ok),1990,2000,2_000_000),(Err(Blocked::NotMeasured),0));
        assert_eq!(claims(Some(&s),None,1990,2000,2_000_000),(Err(Blocked::NoPermission),0),"no permission");
        let mut other=permission();other.build_manifest_sha256="c".repeat(64);
        assert_eq!(claims(Some(&s),Some(&other),1990,2000,2_000_000),(Err(Blocked::NoPermission),0),"permission of another build");
        assert_eq!(claims(Some(&s),Some(&ok),1990,2000,1_999_999),(Err(Blocked::UnitTooSmall),0),"unit under the minimum");
        assert_eq!(claims(Some(&s),Some(&ok),1990,11_000,2_000_000),(Err(Blocked::Expired),0),"expired record");
        let failed=stored(&reports(|_,r|r.yield_ms[0]=5000));
        assert_eq!(claims(Some(&failed),Some(&ok),1990,2000,2_000_000),(Err(Blocked::Failed(Reason::YieldTooSlow)),0),"FAIL record");
        let long_raw=reports(|_,_|{});let long=Stored::open(&serde_json::to_vec(&derive(&long_raw,&here(),2000,1_000_000,d).unwrap()).unwrap(),
            &long_raw,&here(),2000,d).unwrap();
        assert_eq!(claims(Some(&long),Some(&ok),1000,62_000,2_000_000),(Err(Blocked::NoPermission),0),"permission older than 60 s");
    }
    #[test]fn a_build_is_its_manifest_and_the_files_it_names(){
        let m=format!(r#"{{"sha256":{{"aegis-node-windows-host.exe":"{}","aegis-node-cpu-worker.exe":"{}","qualify_cpu.exe":"{}"}}}}"#,
            "1a".repeat(32),"2b".repeat(32),"3c".repeat(32));
        let files=|f:&str|Some(match f{"aegis-node-windows-host.exe"=>"1a","aegis-node-cpu-worker.exe"=>"2b",_=>"3c"}.repeat(32));
        assert_eq!(package_is_its_manifest(m.as_bytes(),files),Some("2b".repeat(32)));
        for changed in PACKAGE_FILES{
            assert_eq!(package_is_its_manifest(m.as_bytes(),|f|if f==changed{Some("9f".repeat(32))}else{files(f)}),None,"{changed}");
            assert_eq!(package_is_its_manifest(m.as_bytes(),|f|if f==changed{None}else{files(f)}),None,"{changed} missing");
            assert_eq!(package_is_its_manifest(m.replace(changed,"other.exe").as_bytes(),files),None,"{changed} not named");
        }
    }
    #[test]fn only_a_run_that_never_began_may_be_taken_again(){
        let one=|edit:&dyn Fn(&mut Report)|reports(|_,r|edit(r)).remove(0);
        let empty=|r:&mut Report|{r.completed=false;r.observe_stop_us=0;r.slowdown_one_thread_bp.clear();
            r.slowdown_half_threads_bp.clear();r.noise_bp.clear();r.yield_ms.clear();};
        assert!(never_began(&one(&empty)));
        assert!(!never_began(&one(&|_|{})),"a finished run");
        // the unit did not stop: measured on 2026-12-22; this must never be thrown away
        assert!(!never_began(&one(&|r|{r.completed=false;r.observe_stop_us=0;r.yield_ms.clear();})));
        assert!(!never_began(&one(&|r|{empty(r);r.limit_enforced=false;})));
        assert!(!never_began(b"not a report"));
    }
    #[test]fn every_blocked_value_has_one_stable_code(){
        let all=[Blocked::NotMeasured,Blocked::Expired,Blocked::UnitTooSmall,Blocked::NoPermission,
            Blocked::Failed(Reason::StopTooSlow),Blocked::Failed(Reason::MeasurementFailed),
            Blocked::Refused(HubReason::BuildStopped),Blocked::Refused(HubReason::OwnerPaused)];
        let mut codes:Vec<&str>=all.iter().map(|b|b.code()).collect();
        assert!(codes.iter().all(|c|!c.is_empty()&&c.bytes().all(|b|b.is_ascii_lowercase()||b==b'_')));
        codes.sort();codes.dedup();assert_eq!(codes.len(),all.len());
    }
}
