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
/// A sample counts when it ends this long after the last durable transition
/// (the provider measures at most 2000 ms) ...
const SAMPLE_END_MS:u64=2000;
/// ... so one that measures 1500 ms starts this long after it.
const SAMPLE_AFTER_MS:u64=700;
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
        if now==0||now<self.window.starts_at_ms||now<self.window.last_now_ms||
            now>=self.window.expires_at_ms{return ClosedWindow;}
        // A stopped lease is not a pending result. Preserve the same
        // all_terminal admission fence, but identify its actual cause.
        if self.window.leases.values().any(|c|c.candidate.is_none()&&
            (c.phase!=Phase::Ready||c.last_id==0||c.scope.expires_at_ms>now)){
            return RecoveryRequired;
        }
        match self.all_terminal(now){
            Ok(true)=>{},
            Ok(false)=>return CandidatePending,
            Err(_)=>return RecoveryRequired,
        }
        let remaining=self.window.remaining().compute_units;
        if remaining==0{return NoCapacity;}
        InspectedDisabled{remaining_cpu_us:remaining,expires_at_ms:self.window.expires_at_ms}
    }
    // A completed candidate is not a completed turn until the exact
    // authenticated receipt is durably recorded. A proven stopped worker
    // retains its full debit and original lease fence until expiry.
    pub(super) fn all_terminal(&self,now:u64)->Result<bool>{
        if self.window.pending_claim().is_some(){return Ok(false);}
        for c in self.window.leases.values(){
            if c.active.is_some(){return Ok(false);}
            if let Some(candidate)=&c.candidate{
                if c.phase!=Phase::Candidate||!self.usage.contains_key(&c.scope.lease)||
                    !self.files.is_closed(candidate)?{return Ok(false);}
            }else if c.phase!=Phase::Ready||c.last_id==0||c.scope.expires_at_ms>now{
                return Ok(false);
            }
        }
        Ok(true)
    }
    // Owner-selected NEW allocation only, never inferred from old remaining
    // CPU or a short measured idle observation. Preserve every lease and
    // measured usage, archive exact previous bytes, no overlapping periods.
    // Internal primitive; trusted host must establish fresh consent, binding,
    // credential expiry and qualified capacity before enabling a caller.
    pub(super) fn renew_reconciled_allocation(&mut self,node:&str,agent:&str,
        start:u64,end:u64,cpu_us:u64,new_slots:usize,now:u64)->Result<()>{
        self.ready()?;
        let w=&self.window;
        if node!=w.node_id()||agent.is_empty()||start<w.expires_at_ms||
            start==0||start>now||now<w.last_now_ms||now>=end||end>JSON_SAFE_MAX||
            cpu_us==0||cpu_us>JSON_SAFE_MAX||new_slots==0||w.remaining.ai_tokens!=0||
            w.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node||c.scope.expires_at_ms>start)||
            !self.all_terminal(now)?{return Err(StoreError::RecoveryRequired);}
        let slots=w.leases.len().checked_add(new_slots).ok_or(StoreError::Device(DeviceDeny::LeaseLimit))?;
        let bytes=super::snapshot::encode(w,true,&self.usage)?;
        if bytes.len().checked_add(4096).is_none_or(|n|n>super::snapshot::MAX_BYTES){
            return Err(StoreError::Device(DeviceDeny::LeaseLimit));
        }
        self.files.archive_window(w,&self.usage)?;
        self.window.starts_at_ms=start;self.window.expires_at_ms=end;self.window.last_now_ms=now;
        self.window.remaining=Budget{compute_units:cpu_us,ai_tokens:0};
        self.window.compute_sample=Sample::default();self.window.ai_sample=Sample::default();
        self.window.max_leases=slots;
        self.commit(Ok(()))
    }
    pub(super) fn local_allocation(&self,node:&str,now:u64)->Result<(u64,u64)>{
        self.ready()?;
        if self.window.node_id()!=node||now<self.window.last_now_ms||now<self.window.starts_at_ms||
            now>=self.window.expires_at_ms||!self.all_terminal(now)?{return Err(StoreError::RecoveryRequired);}
        Ok((self.window.remaining.compute_units,self.window.expires_at_ms))
    }
    // The Unix rule for a proven stopped lease: no new work while the original
    // remote lease may still be held.
    fn proven_stopped(c:&crate::Core)->bool{
        c.phase==Phase::Ready&&c.last_id>0&&c.active.is_none()&&c.candidate.is_none()
    }
    /// Grow the existing allocation's lease table by one, only for a new
    /// locally admissible verified workload. No new budget, no tombstone
    /// deletion, no slot release on revoke. The same shared rule and snapshot
    /// byte limit as the Unix store.
    pub(super) fn ensure_cpu_lease_slot(&mut self,required:u64,now:u64)->Result<()>{
        self.ready()?;
        let w=&self.window;
        if required==0||required>w.remaining.compute_units||w.claim_hold.is_some()||
            w.leases.values().any(|c|c.active.is_some())||
            w.leases.values().any(|c|Self::proven_stopped(c)&&c.scope.expires_at_ms>now){
            return Err(StoreError::RecoveryRequired);
        }
        if now<w.last_now_ms||now<w.starts_at_ms{return Err(StoreError::Device(DeviceDeny::ClockRegression));}
        if now>=w.expires_at_ms{return Err(StoreError::Device(DeviceDeny::WindowExpired));}
        if w.leases.len()<w.max_leases{return Ok(());}
        let bytes=super::snapshot::encode(w,true,&self.usage)?;
        let next=super::one_more_lease_slot(bytes.len(),w.max_leases)?;
        self.window.max_leases=next;
        self.commit(Ok(()))
    }
    pub(super) fn with_reserved_return<T>(&self,c:&Candidate,
        read:impl FnOnce(&[u8],&[u8])->T)->Result<Option<T>>{
        self.files.with_return_spool(c,read)
    }
    pub(super) fn publish_verified_receipt(&self,c:&Candidate,raw_sha:[u8;32])->Result<()>{
        let name=super::return_journal::return_name(c)?;
        let receipt=super::return_journal::encode_verified_receipt(c,raw_sha)?;
        self.files.publish_return_record(&format!("{name}.receipt"),receipt.as_bytes())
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
    /// The clock value from which an idle sample may start so that `hold_claim`
    /// takes it: its whole interval lies after the last durable transition.
    /// A fresh ledger waits for nothing.
    pub(super) fn sample_from_ms(&self)->u64{
        if self.window.compute_sample.last.is_none()||self.window.leases.is_empty(){0}
        else{self.window.last_now_ms.saturating_add(SAMPLE_AFTER_MS)}
    }
    pub(super) fn hold_claim(&mut self,h:ClaimHold,required:ProfiledBudget<'_>,owner:ProfiledBudget<'_>,
        observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,now:u64)->Result<()>{
        self.ready()?;
        if h.required!=required.budget{return Err(StoreError::Device(DeviceDeny::ClaimMismatch));}
        let projected=super::cpu_projection(required,owner,observed,enforced,now)?;
        if !self.all_terminal(now)?||self.window.leases.values().any(|c|c.scope.agent!=h.agent){
            return Err(StoreError::RecoveryRequired);
        }
        // After exact completion, replace a spent idle sample only with a
        // genuinely later observation. The existing provider measures at
        // most 2000 ms; require its entire interval after the last durable
        // transition, so a previous interval cannot be counted twice.
        // Never refill the owner allocation or silently raise its lease cap.
        if let Some(last)=self.window.compute_sample.last{
            if !self.window.leases.is_empty(){
                let next=projected.compute.ok_or(StoreError::RecoveryRequired)?;
                if next.observed_at_ms<=last.observed_at_ms||
                    next.observed_at_ms.checked_sub(self.window.last_now_ms).is_none_or(|n|n<SAMPLE_END_MS){
                    return Err(StoreError::RecoveryRequired);
                }
                if now>=self.window.expires_at_ms||now<self.window.last_now_ms||
                    self.window.leases.len()>=self.window.max_leases||
                    required.budget.compute_units>self.window.remaining.compute_units{
                    return Err(StoreError::RecoveryRequired);
                }
                self.window.compute_sample=Sample::default();
            }
        }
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
    pub(super) fn execute_fixed_held_candidate(&mut self,key:&str,a:Attempt,
        binding:&crate::hub_binding::HubBinding,local:&AdmissionGrant,
        observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,
        authority_deadline:u64,max_age_ms:u64,
        image:crate::device::windows_fixed_image::PinnedFixedImage,memory:u64,
        qualification:crate::windows_job::CpuQualification,
        mut clock:impl FnMut()->u64,mut safe:impl FnMut()->bool,
        owner:&mut dyn FnMut(u64)->bool)->Result<CpuProgress>{
        self.ready()?;
        if self.window.leases.values().any(|c|c.active.is_some()){
            return Err(StoreError::RecoveryRequired);
        }
        let hold=self.window.pending_claim().ok_or(StoreError::RecoveryRequired)?;
        let now=clock();
        let (offer,grant,execution)=crate::worker_contract::cpu_held_execution_plan(hold,key,&a,
            self.window.node_id(),self.window.expires_at_ms,binding,local,&observed,&enforced,
            authority_deadline,qualification.expires_at_ms,max_age_ms,now)
            .map_err(|_|StoreError::Device(DeviceDeny::ClaimMismatch))?;
        let deadline=execution.run_before_ms();
        if deadline<=now||qualification.stop_at(a.reservation.compute_units,now).is_none()||!safe(){
            return Err(StoreError::Device(DeviceDeny::ClaimMismatch));
        }
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        self.begin_held_claim(key,a.clone(),&offer,&grant,p(a.reservation),
            p(grant.owner_limit),observed,enforced,now)?;
        // Recheck the deadline after persistence, before creating any process.
        let start=clock();
        let mut last=start;
        let mut allowed=true;
        let result={
            let mut check=|starting:bool,used:u64|{
                if !allowed{return false;}
                let before=clock();
                // Check time before AND after the potentially blocking read.
                if !execution.permits_safety_interval(starting,last,before,before,authority_deadline,true){
                    crate::stage::at(&format!("time_window_before since_start={} since_last={} left={}",before.saturating_sub(start),before.saturating_sub(last),deadline.saturating_sub(before)));allowed=false;return false;
                }
                // The owner watch looks only while a unit runs: its own CPU
                // time comes from the job's accounting. True ends the unit
                // through the same request_stop path as any other veto.
                let permitted=safe();
                let clear=permitted&&(starting||used==0||!owner(used));
                if permitted&&!clear{crate::stage::at("owner_active");}
                let after=clock();
                allowed=execution.permits_safety_interval(starting,last,before,after,authority_deadline,clear);
                if clear&&!allowed{crate::stage::at("time_window");}
                last=last.max(before).max(after);
                if starting&&allowed{
                    // The unit is about to start: the shell sees it and the
                    // owner watch takes its baseline before the first instruction.
                    let _=owner(0);
                }
                allowed
            };
            let result=if !execution.permits_start(start)||!check(true,0){
                CpuWorkerResult::ProvenStopped
            }else{
                crate::windows_job::native::run_fixed_candidate(image,a.reservation.compute_units,
                    deadline.saturating_sub(start).min(60_000),memory,qualification,start,&mut check)
            };
            // Recheck after exact reap, before positive settlement. A stopped
            // or expired invocation must not refund its unused reservation.
            if matches!(result,CpuWorkerResult::Completed{..})&&!check(false,0){
                CpuWorkerResult::ProvenStopped
            }else{result}
        };
        let finished=clock();
        let result=if (!allowed||finished<last)&&matches!(result,CpuWorkerResult::Completed{..}){
            CpuWorkerResult::ProvenStopped
        }else{result};
        self.settle_after_job(&a,result,start,deadline,finished)
    }
    // Exact external reconciliation only. No implicit release at expiry.
    pub(super) fn claim_held(&self)->bool{self.window.pending_claim().is_some()}
    pub(super) fn release_proven_unstarted_claim(&mut self,key:&str,now:u64)->Result<()>{
        self.ready()?;let r=self.window.release_proven_unstarted_claim(key,now);self.commit(r)
    }
    /// Settle what a cut left behind (`recovery::cut`). The worker of an ended
    /// host is gone: the system ends it with the host (kill on job close), and
    /// this store's lock says that no other host lives.
    /// Returns when to come back, or None: free.
    pub(super) fn settle_cut(dir:&Path,node:&str,agent:&str,now:u64)->Result<Option<u64>>{
        use super::recovery::{cut,Cut};
        let mut files=SnapshotFiles::acquire_private_installer_directory(dir,false)?;
        let (window,usage)=files.load_to_settle()?;
        let mut d=Self{files,window,usage,poisoned:false};
        if d.window.node_id()!=node||d.window.claim_hold.as_ref().is_some_and(|h|h.agent!=agent)||
            d.window.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node){return Err(StoreError::RecoveryRequired);}
        if now<d.window.last_now_ms{return Err(StoreError::Device(DeviceDeny::ClockRegression));}
        match cut(&d.window,now){
            Cut::Nothing=>Ok(None),
            Cut::Until(t)=>Ok(Some(t)),
            Cut::Over{units,claim}=>{
                for a in &units{d.confirm_stopped(a)?;}
                // First the word for its message, then the claim itself.
                if let Some(key)=claim{d.files.record_given_up(&key)?;d.release_proven_unstarted_claim(&key,now)?;}
                Ok(None)
            }
        }
    }
    /// The stopped unit of this mission whose lease the Hub still holds open.
    pub(super) fn stopped_lease(&self,mission:&str,now:u64)->Option<String>{
        self.window.leases.values().find(|c|c.scope.mission==mission&&Self::proven_stopped(c)&&c.scope.expires_at_ms>now)
            .map(|c|c.scope.lease.clone())
    }
    pub(super) fn lease_given_back(&mut self,lease:&str,now:u64)->Result<()>{
        self.ready()?;let r=self.window.lease_given_back(lease,now);self.commit(r)
    }
    /// What the device key may sign: the recorded result of this node.
    pub(super) fn usage_evidence(&self,c:&Candidate)->Result<super::return_journal::CpuUsageEvidence>{
        self.ready()?;
        let lease=&c.attempt.scope.lease;
        if self.window.leases.get(lease).and_then(|l|l.candidate.as_ref())!=Some(c){return Err(StoreError::ReturnDenied);}
        super::return_journal::usage_evidence(c.clone(),*self.usage.get(lease).ok_or(StoreError::Corrupt)?,self.window.node_id())
    }
    // Test-only first-return composition with the same fresh grant and
    // exact candidate checks as Unix. Never called by the shipping host.
    pub(super) fn stage_fixed_return(&self,binding:&crate::hub_binding::HubBinding,grant:&AdmissionGrant,
        origin:&str,handle:&str,retry_key:&str,proof:&super::return_journal::NodeExecutionProof,now:u64,max_age_ms:u64)->Result<Vec<u8>>{
        self.ready()?;
        if now<self.window.last_now_ms||now>=self.window.expires_at_ms||
            self.window.pending_claim().is_some()||self.window.leases.values().any(|c|c.active.is_some()){
            return Err(StoreError::ReturnDenied);
        }
        let candidates=super::snapshot::cpu_recovery_candidates(&self.window,&self.usage,None)?;
        let c=candidates.iter().find(|c|c.attempt.scope.lease==binding.lease_id).ok_or(StoreError::Missing)?;
        let content=crate::worker_contract::fixed_artifact();
        let digest=super::ed25519_seed::sha256(content.as_bytes());
        binding.prepare_return(c,grant,digest,now,max_age_ms).map_err(|_|StoreError::ReturnDenied)?;
        super::return_journal::check_proof(proof,c,self.usage.get(&binding.lease_id).copied(),true,now)?;
        let bytes=super::return_journal::encode_return(binding,origin,handle,retry_key,&content,digest,true,&[],Some(proof))?;
        self.files.stage_return(c,bytes.as_bytes())?;
        Ok(bytes.into_bytes())
    }
    // One original send reservation after a second independently refreshed
    // binding/grant. No remote mutation in this fixture path.
    pub(super) fn reserve_fixed_return(&self,binding:&crate::hub_binding::HubBinding,grant:&AdmissionGrant,
        origin:&str,handle:&str,retry_key:&str,proof:&super::return_journal::NodeExecutionProof,raw:&[u8],now:u64,max_age_ms:u64)->Result<()>{
        self.ready()?;
        if now<self.window.last_now_ms||now>=self.window.expires_at_ms||
            self.window.pending_claim().is_some()||self.window.leases.values().any(|c|c.active.is_some()){
            return Err(StoreError::ReturnDenied);
        }
        let candidates=super::snapshot::cpu_recovery_candidates(&self.window,&self.usage,None)?;
        let c=candidates.iter().find(|c|c.attempt.scope.lease==binding.lease_id).ok_or(StoreError::Missing)?;
        let content=crate::worker_contract::fixed_artifact();
        let digest=super::ed25519_seed::sha256(content.as_bytes());
        binding.prepare_return(c,grant,digest,now,max_age_ms).map_err(|_|StoreError::ReturnDenied)?;
        super::return_journal::check_proof(proof,c,self.usage.get(&binding.lease_id).copied(),true,now)?;
        let expected=super::return_journal::encode_return(binding,origin,handle,retry_key,&content,digest,true,&[],Some(proof))?;
        if expected.as_bytes()!=raw{return Err(StoreError::ReturnDenied);}
        self.files.reserve_fixed_send(c,raw,retry_key)
    }
    // Trusted caller must supply positive exact worker exit and Job drain.
    // No refund. Uncertain outcomes leave the original attempt fenced.
    pub(super) fn confirm_stopped(&mut self,a:&Attempt)->Result<()>{
        self.ready()?;let r=self.window.interrupted(a);self.commit(r)
    }
    // Trusted Job provider result only, for the exact originally charged
    // attempt. Uncertainty and proven stop retain the entire debit. Only a
    // valid completion releases unused local allocation. No host activation.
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
        // Release only unused local allocation after an exact positive Job
        // completion. Never restore a measured idle observation or the lease
        // replay budget: the next turn needs its own fresh resource evidence.
        // Candidate, usage and remaining allocation share one durable write.
        let deny=||StoreError::Device(DeviceDeny::ClaimMismatch);
        if self.window.claim_hold.is_some()||
            self.window.leases.values().filter(|c|c.active.is_some()).count()!=1||
            self.window.leases.get(&a.scope.lease).and_then(|c|c.active.as_ref())!=Some(a)||
            self.usage.contains_key(&a.scope.lease){return Err(deny());}
        let unused=a.reservation.compute_units-used_cpu_us;
        let next=self.window.remaining.compute_units.checked_add(unused)
            .filter(|n|*n<=JSON_SAFE_MAX).ok_or_else(deny)?;
        let result=self.window.finish(a,digest,now);
        if result.is_ok(){
            self.window.remaining.compute_units=next;
            self.usage.insert(a.scope.lease.clone(),used_cpu_us);
        }
        self.commit(result)
    }
    /// Open (or adopt) the current UTC day's window through the one shared day
    /// rule. Only exact receipted results may be left behind; the old snapshot
    /// is archived before the new one is written.
    pub(super) fn open_day_allocation(&mut self,node:&str,agent:&str,now:u64,until:u64,daily:u64)
        ->Result<super::day::DayOutcome>{
        if node!=self.window.node_id()||agent.is_empty()||
            self.window.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node){
            return Err(StoreError::RecoveryRequired);
        }
        let current=super::snapshot::cpu_recovery_candidates(&self.window,&self.usage,Some(self.window.starts_at_ms))?;
        let mut closed=Vec::new();
        for c in current{
            if self.files.is_closed(&c)?{closed.push(c);}
        }
        super::day::open(self,now,until,daily,&closed)
    }
}
/// This store's small durable operations for the one day rule.
impl super::day::DayLedger for WindowsCpuDevice{
    fn day_window(&self)->&DeviceWindow{&self.window}
    fn day_window_mut(&mut self)->&mut DeviceWindow{&mut self.window}
    fn day_candidates_since_start(&self)->Result<Vec<Candidate>>{
        super::snapshot::cpu_recovery_candidates(&self.window,&self.usage,Some(self.window.starts_at_ms))
    }
    fn day_staged(&self,c:&Candidate)->Result<bool>{
        Ok(self.files.with_return_spool(c,|_,_|())?.is_some())
    }
    fn day_archive(&mut self)->Result<()>{self.files.archive_window(&self.window,&self.usage)}
    fn day_persist(&mut self)->Result<()>{self.commit(Ok(()))}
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
    // Shape of a device signature; the real one comes from the enrolled key.
    fn signed(c:&Candidate,used:u64,at:u64)->super::super::return_journal::NodeExecutionProof{
        super::super::return_journal::NodeExecutionProof{node_id:c.attempt.scope.node.clone(),key_generation:1,issued_at_ms:at,
            signature_b64:format!("{}==","A".repeat(86)),cpu_usage:Some(super::super::return_journal::CpuUsageClaim{
                attempt_id:c.attempt.id,reserved_cpu_us:c.attempt.reservation.compute_units,used_cpu_us:used})}
    }
    // Offline cross-layer regression using a synthetic worker outcome and
    // independently supplied fixture Hub/local grant. No network or
    // process launch. Covers immutable submission and restart readback.
    #[test]fn fixed_turn_journal_preserves_measured_debit_and_receipt(){
        let t=Temp::new();let(mut d,a)=charged(&t.0);
        let digest=super::super::ed25519_seed::sha256(crate::worker_contract::fixed_artifact().as_bytes());
        let CpuProgress::Candidate(c)=d.settle_after_job(&a,CpuWorkerResult::Completed{digest,used_cpu_us:7},
            102,700,103).unwrap()else{panic!("candidate required")};
        let mut b=crate::hub_binding::HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
            lease_id:a.scope.lease.clone(),policy_revision:1,required:a.reservation,checked_at_ms:103,expires_at_ms:800};
        let mut g=AdmissionGrant{scope:a.scope.clone(),policy_revision:1,required:a.reservation,
            owner_limit:budget(100).budget,allowed:true,expires_at_ms:700};
        let origin="https://fixture.invalid";let handle="agent";let key="original-return";
        assert_eq!(d.usage_evidence(&c).unwrap().used_cpu_us(),7);
        let mut other=c.clone();other.artifact_sha256=[2;32];assert!(d.usage_evidence(&other).is_err());
        let p=signed(&c,7,104);
        // another CPU figure, another node, or a time the Hub's clock cannot have is not returned
        assert!(d.stage_fixed_return(&b,&g,origin,handle,key,&signed(&c,8,104),104,30).is_err());
        assert!(d.stage_fixed_return(&b,&g,origin,handle,key,&super::super::return_journal::NodeExecutionProof{node_id:"other".into(),..signed(&c,7,104)},104,30).is_err());
        assert!(d.stage_fixed_return(&b,&g,origin,handle,key,&signed(&c,7,104+crate::hub_binding::HUB_CLOCK_AHEAD_MS+1),104,30).is_err());
        g.allowed=false;
        assert!(d.stage_fixed_return(&b,&g,origin,handle,key,&p,104,30).is_err());
        g.allowed=true;
        let raw=d.stage_fixed_return(&b,&g,origin,handle,key,&p,104,30).unwrap();
        let name=super::super::return_journal::return_name(&c).unwrap();
        assert_eq!(std::fs::read(t.0.join(&name)).unwrap(),raw);
        assert!(d.files.with_return_spool(&c,|_,_|panic!("no original intent")).unwrap().is_none());
        b.checked_at_ms=105;
        assert!(d.reserve_fixed_return(&b,&g,origin,handle,"different-return",&p,&raw,106,30).is_err());
        d.reserve_fixed_return(&b,&g,origin,handle,key,&p,&raw,106,30).unwrap();
        assert!(d.reserve_fixed_return(&b,&g,origin,handle,key,&p,&raw,107,30).is_err());
        assert!(d.stage_fixed_return(&b,&g,origin,handle,key,&p,107,30).is_err());
        drop(d);
        // Model a crash after reserving the exact original submission:
        // pending event stays durable while there is no verified receipt.
        use super::super::windows_runtime::{EventCursor,verified_event_return};
        let tag=[5;32];
        let mut cursor=EventCursor::acquire(&t.0,tag,true).unwrap();
        assert!(cursor.begin(1));drop(cursor);
        let cursor=EventCursor::acquire(&t.0,tag,false).unwrap();
        assert_eq!(cursor.pending(),Some(1));
        assert!(!verified_event_return(&t.0,"node","agent",1,"mission",key));
        assert_eq!(cursor.confirmed(),None);
        drop(cursor);
        let d=WindowsCpuDevice::open(&t.0).unwrap();
        assert_eq!(d.window.remaining().compute_units,93);
        assert_eq!(d.window.compute_sample.remaining,Some(80));
        assert_eq!(d.usage.get("lease"),Some(&7));
        d.files.with_return_spool(&c,|original,intent|{
            assert_eq!(original,raw.as_slice());
            assert_eq!(intent,super::super::return_journal::encode_send_intent(&raw,key).unwrap().as_bytes());
            // Fixture of the already validated remote receipt, not an
            // actual Hub reply or permission to award contribution.
            let receipt=super::super::return_journal::encode_verified_receipt(&c,
                super::super::ed25519_seed::sha256(original)).unwrap();
            let path=format!("{name}.receipt");
            d.files.publish_return_record(&path,receipt.as_bytes()).unwrap();
            d.files.publish_return_record(&path,receipt.as_bytes()).unwrap();
            assert!(d.files.publish_return_record(&path,b"conflict").is_err());
        }).unwrap().unwrap();
        drop(d);
        let mut cursor=EventCursor::acquire(&t.0,tag,false).unwrap();
        assert_eq!(cursor.pending(),Some(1));
        for (node,agent,epoch,issue,return_key) in [
            ("wrong","agent",1,"mission",key),("node","wrong",1,"mission",key),
            ("node","agent",2,"mission",key),("node","agent",1,"other",key),
            ("node","agent",1,"mission","unrelated-return")]{
            assert!(!verified_event_return(&t.0,node,agent,epoch,issue,return_key));
            assert_eq!(cursor.pending(),Some(1));
        }
        assert!(verified_event_return(&t.0,"node","agent",1,"mission",key));
        assert!(cursor.confirm(0,1));drop(cursor);
        let cursor=EventCursor::acquire(&t.0,tag,false).unwrap();
        assert_eq!(cursor.confirmed(),Some(1));assert_eq!(cursor.pending(),None);drop(cursor);
        let d=WindowsCpuDevice::open(&t.0).unwrap();
        assert_eq!(d.window.remaining().compute_units,93);
        assert_eq!(d.window.compute_sample.remaining,Some(80));
        assert_eq!(d.usage.get("lease"),Some(&7));
        assert_eq!(super::super::snapshot::cpu_recovery_candidates(&d.window,&d.usage,None).unwrap(),vec![c.clone()]);
        assert!(d.all_terminal(107).unwrap());
        assert_eq!(d.inspect_existing("node",107),super::super::windows_runtime::WorkerInspection::InspectedDisabled{remaining_cpu_us:93,expires_at_ms:1000});
        let original=std::fs::read(t.0.join("device.state")).unwrap();
        let mut d=d;
        // A stale observation cannot replenish consumed idle capacity.
        assert!(d.hold_claim(hold(),budget(20),budget(100),observed(100),observed(100),108).is_err());
        assert_eq!(d.window.remaining().compute_units,93);
        let intent_path=t.0.join(format!("{name}.intent"));
        let original_intent=std::fs::read(&intent_path).unwrap();
        // Test-only corruption of the synthetic marker; no production repair.
        std::fs::write(&intent_path,super::super::return_journal::encode_send_intent(&raw,"wrong-return").unwrap()).unwrap();
        assert!(d.all_terminal(108).is_err());
        assert!(d.renew_reconciled_allocation("node","agent",1000,2000,100,10,1000).is_err());
        std::fs::write(&intent_path,&original_intent).unwrap();
        assert!(d.all_terminal(108).unwrap());
        assert!(d.renew_reconciled_allocation("node","agent",999,2000,100,10,1000).is_err());
        assert!(d.renew_reconciled_allocation("node","wrong",1000,2000,100,10,1000).is_err());
        assert!(d.renew_reconciled_allocation("node","agent",1000,2000,100,0,1000).is_err());
        d.renew_reconciled_allocation("node","agent",1000,5000,100,10,1000).unwrap();
        assert_eq!(std::fs::read(t.0.join("cpu-window-100-1000.state")).unwrap(),original);
        assert_eq!(d.window.remaining().compute_units,100);
        assert_eq!(d.usage.get("lease"),Some(&7));
        assert_eq!(d.window.lease_count(),1);
        assert!(d.renew_reconciled_allocation("node","agent",1000,5000,100,10,1001).is_err());
        drop(d);
        let mut d=WindowsCpuDevice::open(&t.0).unwrap();
        let next=ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{
            compute:Some(Observation{availability:Availability::Available(100),
                observed_at_ms:3100,expires_at_ms:4100}),ai:None}};
        let h=ClaimHold{key:"next-task".into(),mission:"next-mission".into(),..hold()};
        d.hold_claim(h,budget(20),budget(100),next,next,3101).unwrap();
        assert_eq!(d.window.pending_claim().unwrap().key,"next-task");
        assert_eq!(d.window.remaining().compute_units,100);
        assert_eq!(d.usage.get("lease"),Some(&7));
    }

    // This gate is deliberately ignored by the ordinary suite. The owner
    // may run it only on an explicitly approved real Windows runner, with
    // its independently measured qualification and verified trial package.
    // It uses synthetic Hub/local grants: it cannot claim a live mission.
    #[test]
    #[ignore="requires approved Windows runner, measured qualification and exact Worker package"]
    fn qualified_fixed_worker_full_local_turn(){
        use std::time::{SystemTime,UNIX_EPOCH};
        let clock=||u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap();
        let n=|key:&str|std::env::var(key).expect("owner test setting").parse::<u64>().expect("integer");
        let now=clock();
        let q=crate::windows_job::CpuQualification{
            rate_basis_points:u32::try_from(n("AEGIS_TRIAL_RATE_BP")).unwrap(),
            processors:u32::try_from(n("AEGIS_TRIAL_PROCESSORS")).unwrap(),
            observe_stop_us:n("AEGIS_TRIAL_OBSERVE_STOP_US"),
            burst_accounting_us:n("AEGIS_TRIAL_BURST_US"),
            measured_at_ms:n("AEGIS_TRIAL_MEASURED_AT_MS"),
            expires_at_ms:n("AEGIS_TRIAL_EXPIRES_AT_MS"),
        };
        let reserved=n("AEGIS_TRIAL_RESERVED_CPU_US");
        let end=now.checked_add(60_000).unwrap().min(q.expires_at_ms);
        assert!(end>now&&q.stop_at(reserved,now).is_some());
        let path=PathBuf::from(std::env::var_os("AEGIS_TRIAL_WORKER_DIR").expect("owner worker directory"));
        let sha=std::env::var("AEGIS_TRIAL_WORKER_SHA256").expect("owner verified digest");
        assert!(sha.len()==64&&sha.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')));
        let mut expected=[0u8;32];for (i,b) in expected.iter_mut().enumerate(){*b=u8::from_str_radix(&sha[i*2..i*2+2],16).unwrap();}
        // Two real, serial Job invocations in the same private ledger.
        // The total ceiling must be explicitly approved for this test;
        // never multiply an existing one-turn authorization silently.
        let total=n("AEGIS_TRIAL_TOTAL_CPU_US");
        assert!(reserved.checked_mul(2).is_some_and(|v|v<=total)&&total<=JSON_SAFE_MAX);
        let t=Temp::new();
        let mut d=WindowsCpuDevice::create(&t.0,"trial-node".into(),budget(total),now,end,2).unwrap();
        let policy=crate::windows_power::ContinuousPowerPolicy::default();
        let mut power=crate::windows_power::PowerRecovery::default();
        let mut used_total=0u64;
        for turn in 1..=2 {
            let image=super::super::windows_fixed_image::PinnedFixedImage::open(&path,expected).unwrap();
            // Sample real local power and idle counters; no synthetic
            // capacity advertisement. Fixture grant below is intentionally
            // NOT a live admission sample or Hub claim. The fresh interval
            // requirement is the existing 2000 ms observation bound.
            if turn>1{
                let earliest=d.window.last_now_ms.checked_add(2000).unwrap();
                while clock()<earliest{
                    assert!(clock()<end);
                    assert!(power.check(policy,crate::windows_power::observe()).is_ok());
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            let observed=crate::windows_observation::observe(||power.check(policy,crate::windows_power::observe()).is_ok())
                .expect("real idle observation unavailable");
            let at=clock();assert!(at<end&&observed.valid_at(at)&&q.stop_at(reserved,at).is_some());
            let scope=Scope{mission:format!("trial-mission-{turn}"),agent:"trial-agent".into(),node:"trial-node".into(),
                lease:format!("trial-lease-{turn}"),epoch:1,expires_at_ms:end};
            let a=Attempt{scope:scope.clone(),id:1,reservation:budget(reserved).budget};
            let g=AdmissionGrant{scope,policy_revision:1,required:a.reservation,owner_limit:budget(total).budget,allowed:true,expires_at_ms:end};
            let mut b=crate::hub_binding::HubBinding{issue_id:a.scope.mission.clone(),agent_id:a.scope.agent.clone(),
                lease_id:a.scope.lease.clone(),policy_revision:1,required:a.reservation,checked_at_ms:at,expires_at_ms:end};
            let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{compute:Some(Observation{
                availability:Availability::Available(reserved),observed_at_ms:at,expires_at_ms:at.saturating_add(1000).min(end)}),ai:None}};
            let claim_key=format!("trial-claim-{turn}");let return_key=format!("trial-return-{turn}");
            let hold=ClaimHold{key:claim_key.clone(),mission:a.scope.mission.clone(),agent:a.scope.agent.clone(),
                policy_revision:1,required:a.reservation};
            d.hold_claim(hold,budget(reserved),budget(total),sample,sample,clock()).unwrap();
            let result=d.execute_fixed_held_candidate(&claim_key,a.clone(),&b,&g,sample,sample,
                end,60_000,image,n("AEGIS_TRIAL_MEMORY_BYTES"),q,clock,
                ||power.check(policy,crate::windows_power::observe()).is_ok(),&mut |_|false).unwrap();
            let CpuProgress::Candidate(c)=result else{panic!("qualified fixed worker did not complete")};
            let at=clock();assert!(at<end);
            b.checked_at_ms=at;
            let p=signed(&c,d.usage_evidence(&c).unwrap().used_cpu_us(),at);
            let raw=d.stage_fixed_return(&b,&g,"https://fixture.invalid","trial-agent",&return_key,&p,at,60_000).unwrap();
            d.reserve_fixed_return(&b,&g,"https://fixture.invalid","trial-agent",&return_key,&p,&raw,clock(),60_000).unwrap();
            // Synthetic positive receipt exists ONLY inside this isolated
            // test; no Hub credential, remote mutation or contribution.
            let name=super::super::return_journal::return_name(&c).unwrap();
            let receipt=super::super::return_journal::encode_verified_receipt(&c,
                super::super::ed25519_seed::sha256(&raw)).unwrap();
            d.files.publish_return_record(&format!("{name}.receipt"),receipt.as_bytes()).unwrap();
            drop(d);
            d=WindowsCpuDevice::open(&t.0).unwrap();
            let used=*d.usage.get(&c.attempt.scope.lease).unwrap();
            assert!(used>0&&used<=reserved);
            used_total=used_total.checked_add(used).unwrap();
            assert_eq!(d.window.remaining().compute_units,total-used_total);
            assert_eq!(d.window.compute_sample.remaining,Some(0));
            assert!(d.all_terminal(clock()).unwrap());
            assert_eq!(d.window.lease_count(),turn as usize);
            println!("trial_turn={turn} measured_cpu_us={used} remaining_cpu_us={}",d.window.remaining().compute_units);
        }
        assert_eq!(d.usage.len(),2);
    }
    #[test]fn inspection_never_confuses_candidate_or_recovery_with_available_worker(){
        use super::super::windows_runtime::WorkerInspection::*;
        let t=Temp::new();let(mut d,a)=charged(&t.0);
        assert_eq!(d.inspect_existing("node",103),RecoveryRequired);
        d.settle_after_job(&a,CpuWorkerResult::Completed{digest:[1;32],used_cpu_us:7},102,700,103).unwrap();
        assert_eq!(d.inspect_existing("node",104),CandidatePending);
        assert!(d.renew_reconciled_allocation("node","agent",1000,2000,100,10,1000).is_err());
        assert!(d.hold_claim(hold(),budget(20),budget(100),observed(100),observed(100),105).is_err());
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
    #[test]fn job_completion_settles_measured_cpu_and_proven_stop_retains_full_debit(){
        for late in [false,true]{
            let t=Temp::new();let(mut d,a)=charged(&t.0);
            let result=d.settle_after_job(&a,CpuWorkerResult::Completed{digest:[1;32],used_cpu_us:7},
                102,700,if late{700}else{103}).unwrap();
            if late{assert_eq!(result,CpuProgress::Interrupted);}
            else{assert!(matches!(result,CpuProgress::Candidate(_)));}
            let expected=if late{80}else{93};
            assert_eq!(d.window.remaining().compute_units,expected);
            assert_eq!(d.window.compute_sample.remaining,Some(80));
            assert!(d.settle_after_job(&a,CpuWorkerResult::ProvenStopped,102,700,104).is_err());
            assert!(d.finish_after_reap(&a,[1;32],7,104).is_err());
            drop(d);let mut d=WindowsCpuDevice::open(&t.0).unwrap();
            assert_eq!(d.window.remaining().compute_units,expected);
            assert_eq!(d.window.compute_sample.remaining,Some(80));
            assert_eq!(d.usage.get("lease").copied(),if late{None}else{Some(7)});
            assert!(d.finish_after_reap(&a,[1;32],7,105).is_err());
            assert_eq!(d.window.remaining().compute_units,expected);
        }
    }
    #[test]fn stopped_lease_is_recovery_not_candidate_until_original_expiry(){
        use super::super::windows_runtime::WorkerInspection::*;
        let t=Temp::new();let(mut d,a)=charged(&t.0);
        assert_eq!(d.settle_after_job(&a,CpuWorkerResult::ProvenStopped,102,700,103).unwrap(),CpuProgress::Interrupted);
        drop(d);let d=WindowsCpuDevice::open(&t.0).unwrap();
        for now in [103,799]{
            assert_eq!(d.inspect_existing("node",now),RecoveryRequired);
            assert!(d.local_allocation("node",now).is_err());
            assert!(!d.all_terminal(now).unwrap());
        }
        assert!(d.all_terminal(800).unwrap());
        assert_eq!(d.inspect_existing("node",800),InspectedDisabled{remaining_cpu_us:80,expires_at_ms:1000});
        assert_eq!(d.local_allocation("node",800).unwrap(),(80,1000));
        assert!(d.usage.is_empty());
        assert_eq!(d.window.remaining().compute_units,80);
    }
    #[test]fn invalid_measured_completion_does_not_refund(){
        let t=Temp::new();let(mut d,a)=charged(&t.0);
        for used in [0,21]{
            assert!(d.finish_after_reap(&a,[1;32],used,103).is_err());
            assert_eq!(d.window.remaining().compute_units,80);
            assert!(d.usage.is_empty());
        }
        assert_eq!(d.settle_after_job(&a,CpuWorkerResult::ProvenStopped,102,700,104).unwrap(),CpuProgress::Interrupted);
        assert_eq!(d.window.remaining().compute_units,80);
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
