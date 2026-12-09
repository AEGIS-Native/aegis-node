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
    // Read-only inspection under the original exclusive snapshot lock.
    pub(super) fn inspect_existing(&self,expected_node:&str,now:u64)->super::windows_runtime::WorkerInspection{
        use super::windows_runtime::WorkerInspection::*;
        if self.poisoned||self.window.pending_claim().is_some()||
            self.window.leases.values().any(|c|c.active.is_some()){return RecoveryRequired;}
        if self.window.node_id()!=expected_node{return WrongNode;}
        if self.window.leases.values().any(|c|c.candidate.is_some()){return CandidatePending;}
        if now==0||now<self.window.starts_at_ms||now<self.window.last_now_ms||
            now>=self.window.expires_at_ms{return ClosedWindow;}
        let remaining=self.window.remaining().compute_units;
        if remaining==0{return NoCapacity;}
        InspectedDisabled{remaining_cpu_us:remaining,expires_at_ms:self.window.expires_at_ms}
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
    // Test-only composition of the real pinned fixed-image launcher with
    // the SAME persisted hold and settlement. No production route until an
    // independently verified hard combined CPU cap and package trust exist.
    // An observed/enforced sample in a fixture is NOT a runtime capability.
    #[cfg(test)]
    fn execute_fixed_held_candidate(&mut self,key:&str,a:Attempt,
        binding:&crate::hub_binding::HubBinding,local:&AdmissionGrant,
        observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,
        authority_deadline:u64,max_age_ms:u64,
        image:crate::device::windows_fixed_image::PinnedFixedImage,memory:u64,
        qualification:crate::windows_job::CpuQualification,
        mut clock:impl FnMut()->u64,mut safe:impl FnMut()->bool)->Result<CpuProgress>{
        self.ready()?;
        if self.window.leases.values().any(|c|c.active.is_some()){
            return Err(StoreError::RecoveryRequired);
        }
        let hold=self.window.pending_claim().ok_or(StoreError::RecoveryRequired)?;
        let now=clock();
        let (offer,grant,deadline)=crate::worker_contract::cpu_held_plan(hold,key,&a,
            self.window.node_id(),self.window.expires_at_ms,binding,local,&observed,&enforced,
            authority_deadline,max_age_ms,now).map_err(|_|StoreError::Device(DeviceDeny::ClaimMismatch))?;
        let deadline=deadline.min(qualification.expires_at_ms);
        if deadline<=now||qualification.stop_at(a.reservation.compute_units,now).is_none()||!safe(){
            return Err(StoreError::Device(DeviceDeny::ClaimMismatch));
        }
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        self.begin_held_claim(key,a.clone(),&offer,&grant,p(a.reservation),
            p(grant.owner_limit),observed,enforced,now)?;
        // Recheck the deadline after persistence, before creating any process.
        let start=clock();
        let result=if start<now||start>=deadline||!safe(){
            CpuWorkerResult::ProvenStopped
        }else{
            crate::windows_job::native::run_fixed_candidate(image,a.reservation.compute_units,
                deadline.saturating_sub(start).min(60_000),memory,qualification,start,||{
                    let at=clock();at>=start&&at<deadline&&safe()
                })
        };
        let finished=clock();
        self.settle_after_job(&a,result,now,deadline,finished)
    }
    // Exact external reconciliation only. No implicit release at expiry.
    pub(super) fn release_proven_unstarted_claim(&mut self,key:&str,now:u64)->Result<()>{
        self.ready()?;let r=self.window.release_proven_unstarted_claim(key,now);self.commit(r)
    }
    // Test-only first-return composition with the same fresh grant and
    // exact candidate checks as Unix. Never called by the shipping host.
    #[cfg(test)]
    fn stage_fixed_return(&self,binding:&crate::hub_binding::HubBinding,grant:&AdmissionGrant,
        origin:&str,handle:&str,retry_key:&str,now:u64,max_age_ms:u64)->Result<()>{
        self.ready()?;
        if now<self.window.last_now_ms||now>=self.window.expires_at_ms||
            self.window.pending_claim().is_some()||self.window.leases.values().any(|c|c.active.is_some()){
            return Err(StoreError::ReturnDenied);
        }
        let candidates=super::snapshot::cpu_recovery_candidates(&self.window,&self.usage)?;
        let c=candidates.iter().find(|c|c.attempt.scope.lease==binding.lease_id).ok_or(StoreError::Missing)?;
        let content=crate::worker_contract::fixed_artifact();
        let digest=super::ed25519_seed::sha256(content.as_bytes());
        binding.prepare_return(c,grant,digest,now,max_age_ms).map_err(|_|StoreError::ReturnDenied)?;
        let bytes=super::return_journal::encode_return(binding,origin,handle,retry_key,&content,digest,true,&[])?;
        self.files.stage_return(c,bytes.as_bytes())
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
    fn charged(dir:&Path)->(WindowsCpuDevice,Attempt){
        let mut d=WindowsCpuDevice::create(dir,"node".into(),budget(100),100,1000,10).unwrap();
        let scope=Scope{mission:"mission".into(),agent:"agent".into(),node:"node".into(),
            lease:"lease".into(),epoch:1,expires_at_ms:800};
        let a=Attempt{scope:scope.clone(),id:1,reservation:budget(20).budget};
        let o=MissionOffer{mission:scope.mission.clone(),policy_revision:1,open:true,required:a.reservation};
        let g=AdmissionGrant{scope,policy_revision:1,required:a.reservation,owner_limit:budget(100).budget,
            allowed:true,expires_at_ms:700};
        d.hold_claim(hold(),budget(20),budget(100),observed(100),observed(100),101).unwrap();
        d.begin_held_claim("task-1",a.clone(),&o,&g,budget(20),budget(100),observed(100),observed(100),102).unwrap();
        (d,a)
    }
    #[test]fn inspection_never_confuses_candidate_or_recovery_with_available_worker(){
        use super::super::windows_runtime::WorkerInspection::*;
        let t=Temp::new();let(mut d,a)=charged(&t.0);
        assert_eq!(d.inspect_existing("node",103),RecoveryRequired);
        d.settle_after_job(&a,CpuWorkerResult::Completed{digest:[1;32],used_cpu_us:7},102,700,103).unwrap();
        assert_eq!(d.inspect_existing("node",104),CandidatePending);
        drop(d);
        let d=WindowsCpuDevice::open(&t.0).unwrap();
        assert_eq!(d.inspect_existing("wrong",104),WrongNode);
        assert_eq!(d.inspect_existing("node",104),CandidatePending);
    }
    #[test]fn job_uncertainty_preserves_charge_and_restart_fence(){
        let t=Temp::new();let(mut d,a)=charged(&t.0);
        let mut wrong=a.clone();wrong.id+=1;
        assert!(d.settle_after_job(&wrong,CpuWorkerResult::ProvenStopped,102,700,103).is_err());
        assert_eq!(d.settle_after_job(&a,CpuWorkerResult::Uncertain,102,700,103).unwrap(),CpuProgress::Uncertain);
        assert_eq!(d.window.remaining().compute_units,80);
        drop(d);assert!(matches!(WindowsCpuDevice::open(&t.0),Err(StoreError::RecoveryRequired)));
    }
    #[test]fn job_completion_and_proven_stop_persist_without_refund(){
        for late in [false,true]{
            let t=Temp::new();let(mut d,a)=charged(&t.0);
            let result=d.settle_after_job(&a,CpuWorkerResult::Completed{digest:[1;32],used_cpu_us:7},
                102,700,if late{700}else{103}).unwrap();
            if late{assert_eq!(result,CpuProgress::Interrupted);}
            else{assert!(matches!(result,CpuProgress::Candidate(_)));}
            assert_eq!(d.window.remaining().compute_units,80);
            assert!(d.settle_after_job(&a,CpuWorkerResult::ProvenStopped,102,700,104).is_err());
            drop(d);let d=WindowsCpuDevice::open(&t.0).unwrap();
            assert_eq!(d.window.remaining().compute_units,80);
            assert_eq!(d.usage.get("lease").copied(),if late{None}else{Some(7)});
        }
    }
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
