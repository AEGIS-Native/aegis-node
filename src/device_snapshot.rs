//! Existing snapshot format, OS-neutral codec. No file operations, locks,
//! grants or recovery authority. The actual durable store still owns these.
use super::*;
use crate::admission::CPU_TIME_US_V1;
pub(super) const MAGIC:&[u8]=b"AEGISNODE3";
pub(super) const HOLD_MAGIC:&[u8]=b"AEGISNODE4";
pub(super) const CPU_MAGIC:&[u8]=b"AEGISNODE5";
// V6 extends the existing CPU snapshot only. V5 undated rows stay unknown.
const CPU_DATED_MAGIC:&[u8]=b"AEGISNODE6";
pub(super) const MAX_BYTES:usize=16*1024*1024;
#[derive(Debug)]
pub enum StoreError { Io(std::io::Error), Corrupt, Locked, Exists, Missing,
    UntrustedDirectory, Poisoned, RecoveryRequired, ReturnDenied, Device(DeviceDeny) }
impl From<std::io::Error> for StoreError{fn from(e:std::io::Error)->Self{Self::Io(e)}}
pub(super) type Result<T>=std::result::Result<T,StoreError>;
pub(super) fn corrupt<T>()->Result<T>{Err(StoreError::Corrupt)}
// Existing state is the authority; no new recovery ledger or reset.
#[cfg(any(windows,test))]
pub(super) fn requires_reconciliation(w:&DeviceWindow)->bool{
    w.claim_hold.is_some()||w.leases.values().any(|c|c.active.is_some())
}
// Non-cryptographic accidental corruption detector; OS permissions are the trust
// boundary. This does NOT protect against malicious modification or rollback.
fn check(bytes:&[u8])->u64{bytes.iter().fold(0xcbf29ce484222325u64,|h,b|(h^(*b as u64)).wrapping_mul(0x100000001b3))}
fn num(out:&mut Vec<u8>,n:u64){out.extend(n.to_le_bytes())}
fn string(out:&mut Vec<u8>,s:&str){num(out,s.len() as u64);out.extend(s.as_bytes())}
fn budget(out:&mut Vec<u8>,b:Budget){num(out,b.compute_units);num(out,b.ai_tokens)}
fn scope(out:&mut Vec<u8>,s:&Scope){
    for v in [&s.mission,&s.agent,&s.node,&s.lease]{string(out,v)}
    num(out,s.epoch);num(out,s.expires_at_ms);
}
fn sample(out:&mut Vec<u8>,s:&Sample){
    match s.last {
        None=>out.push(0),
        Some(o)=>{
            match o.availability{Availability::Unknown=>out.push(1),
                Availability::Unavailable=>out.push(2),Availability::Available(n)=>{out.push(3);num(out,n)}}
            num(out,o.observed_at_ms);num(out,o.expires_at_ms);
        }
    }
    match s.remaining{None=>out.push(0),Some(n)=>{out.push(1);num(out,n)}}
}
// An explicit CPU profile belongs to the entire allocation window,
// including all holds, running attempts and candidates. Never migrate an
// unprofiled snapshot by interpreting the same numbers as CPU time.
fn cpu_snapshot_valid(w:&DeviceWindow,usage:&BTreeMap<String,u64>)->bool{
    if w.remaining.ai_tokens!=0||w.ai_sample.last.is_some()||w.ai_sample.remaining.is_some()||
        w.claim_hold.as_ref().is_some_and(|h|h.required.compute_units==0||h.required.ai_tokens!=0){return false;}
    let mut candidates=0;
    for (id,c) in &w.leases{
        if c.remaining.ai_tokens!=0||c.active.as_ref().is_some_and(|a|
            a.reservation.compute_units==0||a.reservation.ai_tokens!=0){return false;}
        if let Some(at)=c.candidate_completed_at_ms{
            if c.candidate.is_none()||at==0||at>JSON_SAFE_MAX||at>w.last_now_ms||at>=c.scope.expires_at_ms{return false;}
        }
        if let Some(result)=&c.candidate{
            candidates+=1;
            let b=result.attempt.reservation;
            if b.ai_tokens!=0||!usage.get(id).is_some_and(|n|*n>0&&*n<=b.compute_units){return false;}
        }
    }
    usage.len()==candidates
}
pub(super) fn encode(w:&DeviceWindow,cpu:bool,usage:&BTreeMap<String,u64>)->Result<Vec<u8>>{
    // Preserve exact legacy bytes. Old binaries reject CPU_MAGIC instead
    // of stripping the profile or reopening it as a legacy allocation.
    if (cpu&&!cpu_snapshot_valid(w,usage))||(!cpu&&!usage.is_empty()){return corrupt();}
    let dated=cpu&&w.leases.values().any(|c|c.candidate_completed_at_ms.is_some());
    let mut out=if dated{CPU_DATED_MAGIC}else if cpu{CPU_MAGIC}else if w.claim_hold.is_some(){HOLD_MAGIC}else{MAGIC}.to_vec();
    if cpu{string(&mut out,CPU_TIME_US_V1);out.push(u8::from(w.claim_hold.is_some()));}
    string(&mut out,&w.node);
    num(&mut out,w.starts_at_ms);num(&mut out,w.expires_at_ms);num(&mut out,w.last_now_ms);
    budget(&mut out,w.remaining);num(&mut out,w.max_leases as u64);
    sample(&mut out,&w.compute_sample);sample(&mut out,&w.ai_sample);
    num(&mut out,w.leases.len() as u64);
    for c in w.leases.values(){
        scope(&mut out,&c.scope);budget(&mut out,c.remaining);num(&mut out,c.last_id);
        out.push(match c.phase{Phase::Ready=>0,Phase::Running=>1,Phase::Candidate=>2,Phase::Revoked=>3});
        if let Some(a)=&c.active{num(&mut out,a.id);budget(&mut out,a.reservation);num(&mut out,c.active_revision.ok_or(StoreError::Corrupt)?)}
        if let Some(candidate)=&c.candidate{
            num(&mut out,candidate.attempt.id);budget(&mut out,candidate.attempt.reservation);
            num(&mut out,candidate.policy_revision.ok_or(StoreError::Corrupt)?);
            out.extend(candidate.artifact_sha256);
            if dated{num(&mut out,c.candidate_completed_at_ms.unwrap_or(0));}
        }
        if out.len()>MAX_BYTES-8{return corrupt()}
    }
    if let Some(h)=&w.claim_hold{
        if !h.valid(){return corrupt();}
        string(&mut out,&h.key);string(&mut out,&h.mission);string(&mut out,&h.agent);
        num(&mut out,h.policy_revision);budget(&mut out,h.required);
    }
    if cpu{
        num(&mut out,usage.len() as u64);
        for (lease,n) in usage{string(&mut out,lease);num(&mut out,*n);}
    }
    if out.len()>MAX_BYTES-8{return corrupt();}
    let sum=check(&out);num(&mut out,sum);Ok(out)
}
struct Reader<'a>{b:&'a [u8],p:usize}
impl<'a> Reader<'a>{
    fn take(&mut self,n:usize)->Result<&'a [u8]>{
        let end=self.p.checked_add(n).ok_or(StoreError::Corrupt)?;
        let s=self.b.get(self.p..end).ok_or(StoreError::Corrupt)?;self.p=end;Ok(s)
    }
    fn byte(&mut self)->Result<u8>{Ok(self.take(1)?[0])}
    fn num(&mut self)->Result<u64>{Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_|StoreError::Corrupt)?))}
    fn string(&mut self)->Result<String>{
        let n=usize::try_from(self.num()?).map_err(|_|StoreError::Corrupt)?;
        if n==0||n>256{return corrupt()}
        Ok(std::str::from_utf8(self.take(n)?).map_err(|_|StoreError::Corrupt)?.to_owned())
    }
    fn budget(&mut self)->Result<Budget>{
        let b=Budget{compute_units:self.num()?,ai_tokens:self.num()?};
        if b.compute_units>JSON_SAFE_MAX||b.ai_tokens>JSON_SAFE_MAX{return corrupt()}Ok(b)
    }
    fn scope(&mut self)->Result<Scope>{Ok(Scope{mission:self.string()?,agent:self.string()?,
        node:self.string()?,lease:self.string()?,epoch:self.num()?,expires_at_ms:self.num()?})}
    fn sample(&mut self,now:u64)->Result<Sample>{
        let status=self.byte()?;
        let last=if status==0{None}else{
            let availability=match status{1=>Availability::Unknown,2=>Availability::Unavailable,
                3=>Availability::Available(self.num()?),_=>return corrupt()};
            let o=Observation{availability,observed_at_ms:self.num()?,expires_at_ms:self.num()?};
            if o.observed_at_ms>now||o.expires_at_ms<=o.observed_at_ms{return corrupt()}Some(o)
        };
        let remaining=match self.byte()?{0=>None,1=>Some(self.num()?),_=>return corrupt()};
        match (last,remaining){
            (None,Some(_))=>return corrupt(),
            (Some(Observation{availability:Availability::Available(n),..}),Some(r)) if r>n=>return corrupt(),
            (Some(Observation{availability:Availability::Available(_),..}),None)=>return corrupt(),
            _=>{}
        }Ok(Sample{last,remaining})
    }
}
pub(super) fn decode(bytes:&[u8])->Result<(DeviceWindow,bool,BTreeMap<String,u64>)>{
    if bytes.len()<MAGIC.len()+8||bytes.len()>MAX_BYTES{return corrupt()}
    let (body,sum)=bytes.split_at(bytes.len()-8);
    if check(body)!=u64::from_le_bytes(sum.try_into().map_err(|_|StoreError::Corrupt)?){return corrupt()}
    let mut r=Reader{b:body,p:0};let magic=r.take(MAGIC.len())?;
    let dated=magic==CPU_DATED_MAGIC;
    let cpu=magic==CPU_MAGIC||dated;
    let has_hold=if cpu{
        if r.string()?!=CPU_TIME_US_V1{return corrupt();}
        match r.byte()?{0=>false,1=>true,_=>return corrupt()}
    }else{magic==HOLD_MAGIC};
    if magic!=MAGIC&&magic!=HOLD_MAGIC&&!cpu{return corrupt()}
    let node=r.string()?;let starts_at_ms=r.num()?;let expires_at_ms=r.num()?;let last_now_ms=r.num()?;
    if starts_at_ms>=expires_at_ms||last_now_ms<starts_at_ms{return corrupt()}
    let remaining=r.budget()?;let max_leases=usize::try_from(r.num()?).map_err(|_|StoreError::Corrupt)?;
    if max_leases==0{return corrupt()}
    let compute_sample=r.sample(last_now_ms)?;let ai_sample=r.sample(last_now_ms)?;
    let count=usize::try_from(r.num()?).map_err(|_|StoreError::Corrupt)?;
    if count>max_leases||count>body.len()/32{return corrupt()}
    let mut leases=BTreeMap::new();
    for _ in 0..count{
        let s=r.scope()?;let id=s.lease.clone();let b=r.budget()?;let last_id=r.num()?;
        if s.node!=node{return corrupt()}
        let mut c=Core::new(s,b).map_err(|_|StoreError::Corrupt)?;
        c.last_id=last_id;
        c.phase=match r.byte()?{0=>Phase::Ready,1=>Phase::Running,2=>Phase::Candidate,3=>Phase::Revoked,_=>return corrupt()};
        if c.phase==Phase::Running{
            let id=r.num()?;let reservation=r.budget()?;
            if id==0||id!=last_id||(reservation.compute_units==0&&reservation.ai_tokens==0){return corrupt()}
            let revision=r.num()?;if revision==0||revision>JSON_SAFE_MAX{return corrupt()}
            c.active_revision=Some(revision);
            c.active=Some(Attempt{scope:c.scope.clone(),id,reservation});
        }
        if c.phase==Phase::Candidate{
            let id=r.num()?;let reservation=r.budget()?;
            let revision=r.num()?;if revision==0||revision>JSON_SAFE_MAX{return corrupt()}
            let artifact_sha256:[u8;32]=r.take(32)?.try_into().map_err(|_|StoreError::Corrupt)?;
            if id==0||id!=last_id||artifact_sha256==[0;32]||(reservation.compute_units==0&&reservation.ai_tokens==0){return corrupt()}
            c.candidate=Some(Candidate{attempt:Attempt{scope:c.scope.clone(),id,reservation},policy_revision:Some(revision),artifact_sha256});
            if dated{let at=r.num()?;c.candidate_completed_at_ms=(at!=0).then_some(at);}
        }
        if leases.insert(id,c).is_some(){return corrupt()}
    }
    let claim_hold=if has_hold{
        let h=ClaimHold{key:r.string()?,mission:r.string()?,agent:r.string()?,policy_revision:r.num()?,required:r.budget()?};
        if !h.valid()||leases.len()>=max_leases||leases.values().any(|c|c.active.is_some())||
            h.required.compute_units>remaining.compute_units||h.required.ai_tokens>remaining.ai_tokens{return corrupt();}
        Some(h)
    }else{None};
    let mut usage=BTreeMap::new();
    if cpu{
        let n=usize::try_from(r.num()?).map_err(|_|StoreError::Corrupt)?;
        if n>count{return corrupt();}
        for _ in 0..n{if usage.insert(r.string()?,r.num()?).is_some(){return corrupt();}}
    }
    if r.p!=body.len(){return corrupt()}
    let w=DeviceWindow{node,starts_at_ms,expires_at_ms,last_now_ms,remaining,max_leases,leases,compute_sample,ai_sample,claim_hold};
    if cpu&&!cpu_snapshot_valid(&w,&usage){return corrupt();}
    // Reject noncanonical V6 with no dated candidate. Never infer a date from
    // last_now_ms, file mtime, current allocation, or an old V5 row.
    if dated&&!w.leases.values().any(|c|c.candidate_completed_at_ms.is_some()){return corrupt();}
    Ok((w,cpu,usage))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn legacy_snapshot_bytes_unchanged() {
        let w=DeviceWindow::new("node".into(),Budget{compute_units:100,ai_tokens:100},100,1000,10).unwrap();
        let expected=vec![65,69,71,73,83,78,79,68,69,51,4,0,0,0,0,0,0,0,110,111,100,101,100,0,0,0,0,0,0,0,232,3,0,0,0,0,0,0,100,0,0,0,0,0,0,0,100,0,0,0,0,0,0,0,100,0,0,0,0,0,0,0,10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,158,221,92,140,73,98,180,254];
        let bytes=encode(&w,false,&BTreeMap::new()).unwrap();
        assert_eq!(bytes,expected);
        let (restored,cpu,usage)=decode(&bytes).unwrap();
        assert!(!cpu); assert!(usage.is_empty());
        assert_eq!(encode(&restored,cpu,&usage).unwrap(),bytes);
    }
    #[test] fn dated_cpu_candidate_roundtrip_without_backfill(){
        let mut w=DeviceWindow::new("node".into(),Budget{compute_units:100,ai_tokens:0},100,1000,10).unwrap();
        let scope=Scope{mission:"mission".into(),agent:"agent".into(),node:"node".into(),lease:"lease".into(),epoch:1,expires_at_ms:900};
        let mut c=Core::new(scope.clone(),Budget{compute_units:20,ai_tokens:0}).unwrap();
        let a=Attempt{scope,id:1,reservation:Budget{compute_units:20,ai_tokens:0}};
        c.begin(a.clone(),101).unwrap();c.active_revision=Some(1);
        let candidate=c.finish(&a,[7;32],103).unwrap();
        w.last_now_ms=110;
        w.leases.insert("lease".into(),c);
        let mut usage=BTreeMap::new();usage.insert("lease".into(),7);
        let bytes=encode(&w,true,&usage).unwrap();
        assert!(bytes.starts_with(CPU_DATED_MAGIC));
        let (mut restored,cpu,stored)=decode(&bytes).unwrap();
        assert!(cpu);assert_eq!(stored,usage);
        assert_eq!(restored.leases["lease"].candidate.as_ref(),Some(&candidate));
        assert_eq!(restored.leases["lease"].candidate_completed_at_ms,Some(103));
        assert_eq!(encode(&restored,true,&stored).unwrap(),bytes);
        // Old CPU format remains exactly encodable and unknown, not inferred.
        restored.leases.get_mut("lease").unwrap().candidate_completed_at_ms=None;
        let old=encode(&restored,true,&stored).unwrap();
        assert!(old.starts_with(CPU_MAGIC));
        let (mut old_window,_,old_usage)=decode(&old).unwrap();
        assert_eq!(old_window.leases["lease"].candidate_completed_at_ms,None);
        assert_eq!(encode(&old_window,true,&old_usage).unwrap(),old);
        for at in [111,900,JSON_SAFE_MAX+1]{
            old_window.leases.get_mut("lease").unwrap().candidate_completed_at_ms=Some(at);
            assert!(matches!(encode(&old_window,true,&old_usage),Err(StoreError::Corrupt)));
        }
        // Retired candidates survive existing allocation rollover with their
        // original timestamp, even when older than the new allocation start.
        restored.leases.get_mut("lease").unwrap().candidate_completed_at_ms=Some(103);
        restored.starts_at_ms=1000;restored.expires_at_ms=2000;restored.last_now_ms=1000;
        let (roll,_,_)=decode(&encode(&restored,true,&stored).unwrap()).unwrap();
        assert_eq!(roll.leases["lease"].candidate_completed_at_ms,Some(103));
    }
    #[test] fn cpu_snapshot_and_corruption_fail_closed() {
        let w=DeviceWindow::new("node".into(),Budget{compute_units:100,ai_tokens:0},100,1000,10).unwrap();
        let bytes=encode(&w,true,&BTreeMap::new()).unwrap();
        assert!(bytes.starts_with(CPU_MAGIC));
        let (restored,cpu,usage)=decode(&bytes).unwrap();
        assert!(cpu); assert!(usage.is_empty());
        assert_eq!(encode(&restored,cpu,&usage).unwrap(),bytes);
        let mut corrupt_bytes=bytes.clone(); corrupt_bytes[0]^=1;
        assert!(matches!(decode(&corrupt_bytes),Err(StoreError::Corrupt)));
        assert!(matches!(decode(&bytes[..bytes.len()-1]),Err(StoreError::Corrupt)));
        let mut extra=bytes.clone(); extra.push(0);
        assert!(matches!(decode(&extra),Err(StoreError::Corrupt)));
        let mut bogus=BTreeMap::new(); bogus.insert("unbound".into(),1);
        assert!(matches!(encode(&w,true,&bogus),Err(StoreError::Corrupt)));
        assert!(matches!(encode(&w,false,&bogus),Err(StoreError::Corrupt)));
    }
}
