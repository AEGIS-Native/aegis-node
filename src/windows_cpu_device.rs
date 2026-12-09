//! Windows CPU-time durable admission slice, using the SAME DeviceWindow,
//! shared projection and snapshot format as Unix. Internal only: no host
//! authority, actual launch or permission to issue remote claims is provided.
//! Uncertain persistence or a restarted unresolved attempt denies use.
use super::*;
use super::{snapshot::{Result,StoreError},windows_snapshot::SnapshotFiles};
use crate::admission::{CPU_TIME_US_V1,ProfiledBudget,ProfiledResources};
use crate::worker_contract::{CpuProgress,CpuWorkerResult,cpu_completion_valid};
use std::path::Path;

pub(super) struct WindowsCpuDevice{
    files:SnapshotFiles,window:DeviceWindow,usage:BTreeMap<String,u64>,poisoned:bool,
}
impl WindowsCpuDevice{
    pub(super) fn create(dir:&Path,node:String,allocation:ProfiledBudget<'_>,starts:u64,expires:u64,max_leases:usize)->Result<Self>{
        if allocation.profile!=CPU_TIME_US_V1||allocation.budget.ai_tokens!=0||
            allocation.budget.compute_units==0||allocation.budget.compute_units>JSON_SAFE_MAX||
            starts==0||expires>JSON_SAFE_MAX{return Err(StoreError::Device(DeviceDeny::InvalidAllocation));}
        let window=DeviceWindow::new(node,allocation.budget,starts,expires,max_leases).map_err(StoreError::Device)?;
        let mut files=SnapshotFiles::acquire_private_installer_directory(dir,true)?;
        let usage=BTreeMap::new();
        files.persist(&window,true,&usage)?;
        Ok(Self{files,window,usage,poisoned:false})
    }
    pub(super) fn open(dir:&Path)->Result<Self>{
        let mut files=SnapshotFiles::acquire_private_installer_directory(dir,false)?;
        let (window,usage)=files.load(true)?;
        Ok(Self{files,window,usage,poisoned:false})
    }
    fn ready(&self)->Result<()>{
        if self.poisoned{return Err(StoreError::Poisoned);}Ok(())
    }
    fn commit<T>(&mut self,r:std::result::Result<T,DeviceDeny>)->Result<T>{
        // Preserve even a denied transition's clock and resource watermark.
        // No positive admission can escape a failed write/readback.
        if let Err(e)=self.files.persist(&self.window,true,&self.usage){
            self.poisoned=true;return Err(e);
        }
        r.map_err(StoreError::Device)
    }
    pub(super) fn hold_claim(&mut self,h:ClaimHold,required:ProfiledBudget<'_>,owner:ProfiledBudget<'_>,
        observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,now:u64)->Result<()>{
        self.ready()?;
        if h.required!=required.budget{return Err(StoreError::Device(DeviceDeny::ClaimMismatch));}
        let projected=super::cpu_projection(required,owner,observed,enforced,now)?;
        let r=self.window.hold_claim(h,projected,now);
        self.commit(r)
    }
    // Caller still needs the exact authenticated lease/grant and independent
    // runtime containment proof. This alone must never start a worker.
    pub(super) fn begin_held_claim(&mut self,key:&str,a:Attempt,o:&MissionOffer,g:&AdmissionGrant,
        required:ProfiledBudget<'_>,owner:ProfiledBudget<'_>,observed:ProfiledResources<'_>,
        enforced:ProfiledResources<'_>,now:u64)->Result<()>{
        self.ready()?;
        if required.budget!=a.reservation||required.budget!=o.required||required.budget!=g.required||
            owner.budget!=g.owner_limit{return Err(StoreError::Device(DeviceDeny::ClaimMismatch));}
        let projected=super::cpu_projection(required,owner,observed,enforced,now)?;
        let r=self.window.begin_held_claim(key,a,owner.budget,o,g,projected,now);
        self.commit(r)
    }
    // Exact external reconciliation only. No implicit release at expiry.
    pub(super) fn release_proven_unstarted_claim(&mut self,key:&str,now:u64)->Result<()>{
        self.ready()?;let r=self.window.release_proven_unstarted_claim(key,now);self.commit(r)
    }
    // Trusted caller must supply positive exact worker exit and Job drain.
    // No refund. Uncertain outcomes leave the original attempt fenced.
    pub(super) fn confirm_stopped(&mut self,a:&Attempt)->Result<()>{
        self.ready()?;let r=self.window.interrupted(a);self.commit(r)
    }
    // Trusted Job provider result only, for the exact originally charged
    // attempt. Uncertainty keeps the durable fence; even a proven stop
    // never refunds the charge. No host activation or claim dispatch here.
    pub(super) fn settle_after_job(&mut self,a:&Attempt,result:CpuWorkerResult,
        started:u64,deadline:u64,finished:u64)->Result<CpuProgress>{
        self.ready()?;
        if !self.window.leases.values().any(|c|c.active.as_ref()==Some(a)){
            return Err(StoreError::Device(DeviceDeny::ClaimMismatch));
        }
        match result{
            CpuWorkerResult::Uncertain=>Ok(CpuProgress::Uncertain),
            CpuWorkerResult::ProvenStopped=>{
                self.confirm_stopped(a)?;Ok(CpuProgress::Interrupted)
            }
            CpuWorkerResult::Completed{digest,used_cpu_us}=>{
                if !cpu_completion_valid(a,digest,used_cpu_us,started,deadline,finished){
                    self.confirm_stopped(a)?;return Ok(CpuProgress::Interrupted);
                }
                Ok(CpuProgress::Candidate(self.finish_after_reap(a,digest,used_cpu_us,finished)?))
            }
        }
    }
    pub(super) fn finish_after_reap(&mut self,a:&Attempt,digest:[u8;32],used_cpu_us:u64,now:u64)->Result<Candidate>{
        self.ready()?;
        if used_cpu_us==0||used_cpu_us>a.reservation.compute_units||a.reservation.ai_tokens!=0{
            return Err(StoreError::Device(DeviceDeny::ClaimMismatch));
        }
        let result=self.window.finish(a,digest,now);
        if result.is_ok(){self.usage.insert(a.scope.lease.clone(),used_cpu_us);}
        self.commit(result)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::{path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{fn new()->Self{
        let p=std::env::temp_dir().join(format!("aegis-node-win-cpu-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        super::super::windows_acl::create_test_directory(&p,false);Self(p)
    }}
    impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    fn budget(n:u64)->ProfiledBudget<'static>{ProfiledBudget{profile:CPU_TIME_US_V1,budget:Budget{compute_units:n,ai_tokens:0}}}
    fn observed(n:u64)->ProfiledResources<'static>{ProfiledResources{profile:CPU_TIME_US_V1,
        resources:Resources{compute:Some(Observation{availability:Availability::Available(n),
            observed_at_ms:100,expires_at_ms:900}),ai:None}}}
    fn hold()->ClaimHold{ClaimHold{key:"task-1".into(),mission:"mission".into(),agent:"agent".into(),
        policy_revision:1,required:budget(20).budget}}
    #[test]fn same_unit_hold_is_persisted_and_fenced_on_restart(){
        let t=Temp::new();
        let mut d=WindowsCpuDevice::create(&t.0,"node".into(),budget(100),100,1000,10).unwrap();
        d.hold_claim(hold(),budget(20),budget(100),observed(100),observed(100),101).unwrap();
        assert!(d.window.pending_claim().is_some());
        assert_eq!(d.window.remaining().compute_units,100);
        drop(d);
        assert!(matches!(WindowsCpuDevice::open(&t.0),Err(StoreError::RecoveryRequired)));
        assert!(WindowsCpuDevice::create(&t.0,"node".into(),budget(100),100,1000,10).is_err());
    }
    #[test]fn enforced_capacity_and_proven_unstarted_release_preserve_allocation(){
        let t=Temp::new();
        let mut d=WindowsCpuDevice::create(&t.0,"node".into(),budget(100),100,1000,10).unwrap();
        assert!(d.hold_claim(hold(),budget(20),budget(100),observed(100),observed(19),101).is_err());
        assert!(d.window.pending_claim().is_none());
        d.hold_claim(hold(),budget(20),budget(100),observed(100),observed(100),101).unwrap();
        assert!(d.release_proven_unstarted_claim("wrong",102).is_err());
        assert!(d.window.pending_claim().is_some());
        d.release_proven_unstarted_claim("task-1",102).unwrap();
        drop(d);
        let d=WindowsCpuDevice::open(&t.0).unwrap();
        assert!(d.window.pending_claim().is_none());assert_eq!(d.window.remaining().compute_units,100);
    }
}
