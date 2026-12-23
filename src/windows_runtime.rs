//! Explicit first-install and installed worker / original ledger inspection.
//! No capacity advertising, permission to execute, automatic repair,
//! reset or clearing of unresolved attempts.
use super::{windows_cpu_device::WindowsCpuDevice,windows_fixed_image::PinnedFixedImage,
    snapshot::StoreError};
use crate::admission::JSON_SAFE_MAX;
use std::{path::{Path,PathBuf},fs::File};
pub use super::windows_snapshot::{EventCursor,PinnedQualification};
/// Owner-local pinned qualification record and raw reports. This does not
/// judge the measurement or grant any worker execution.
pub fn pin_qualification_artifacts(qualification:&Path,count:impl Fn(&[u8])->Option<usize>)->Option<PinnedQualification>{
    super::windows_snapshot::pin_qualification(qualification,count).ok()
}

/// Explicit first-install roots, under an already verified private NTFS
/// parent. No existing ACL changes, credentials, network or activation.
pub struct FreshRuntimeRoots{
    pub device:PathBuf,
    pub receipt:PathBuf,
    pub ledger:PathBuf,
}
pub fn create_fresh_runtime_roots(parent:&Path)->Option<FreshRuntimeRoots>{
    let (_parent,volume)=super::windows_snapshot::directory_chain(parent).ok()?;
    let roots=FreshRuntimeRoots{device:parent.join("device"),receipt:parent.join("receipt"),
        ledger:parent.join("ledger")};
    let dirs=[&roots.device,&roots.receipt,&roots.ledger];
    if dirs.iter().any(|dir|!super::windows_snapshot::absent(dir).unwrap_or(false)){return None;}
    for dir in dirs{
        super::windows_acl::create_private_directory(dir).ok()?;
        let (_verified,actual)=super::windows_snapshot::directory_chain(dir).ok()?;
        if actual!=volume{return None;}
    }
    // Partial failure is preserved; never delete or automatically retry.
    Some(roots)
}


/// Explicit fresh workspace provisioning. Only new directories are created;
/// no existing ACL is changed and partial failure is never auto-cleaned.
pub fn prepare_owner_trial_workspace(root:&Path)->bool{
    let result=(||{
        let parent=root.parent()?;
        let name=root.file_name()?;
        if name.is_empty()||!matches!(root.components().last(),Some(std::path::Component::Normal(_))){
            return None;
        }
        let (_parents,volume)=super::windows_snapshot::provisioning_parent(parent).ok()?;
        if !super::windows_snapshot::absent(root).ok()?{return None;}
        super::windows_acl::create_private_directory(root).ok()?;
        let (_root,actual)=super::windows_snapshot::directory_chain(root).ok()?;
        if actual!=volume{return None;}
        for name in ["data","package","evidence"]{
            let child=root.join(name);
            super::windows_acl::create_private_directory(&child).ok()?;
            let (_child,actual)=super::windows_snapshot::directory_chain(&child).ok()?;
            if actual!=volume{return None;}
        }
        create_fresh_runtime_roots(&root.join("data"))?;
        Some(())
    })();
    result.is_some()
}

/// Holds validated owner-private roots and the expected Worker image.
/// This is inspection, not signed package provenance or launch authority.
pub struct InstallationGuard{
    _roots:Vec<Vec<File>>,
    _image:PinnedFixedImage,
    ledger:std::path::PathBuf,
    package:PathBuf,
    release_sha256:[u8;32],
    device:PathBuf,
    receipt:PathBuf,
}
pub fn inspect_installation_roots(key:&Path,receipt:&Path,ledger:&Path,package:&Path,
    release_sha256:[u8;32])->Option<InstallationGuard>{
    let roots=super::windows_snapshot::distinct_private_roots(&[key,receipt,ledger,package]).ok()?;
    let image=PinnedFixedImage::open(package,release_sha256).ok()?;
    Some(InstallationGuard{_roots:roots,_image:image,ledger:ledger.to_owned(),
        package:package.to_owned(),release_sha256,device:key.to_owned(),receipt:receipt.to_owned()})
}
// Shared by the installation guard and the offline durable-ledger fixture.
// Exactly one original candidate and canonical positive receipt; no mutation.
pub(super) fn verified_event_return(ledger:&Path,node:&str,agent:&str,epoch:u64,issue:&str,key:&str)->bool{
    let checked=(||{
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.pending_claim().is_some()||
            window.leases.values().any(|c|c.active.is_some()||c.scope.agent!=agent||c.scope.node!=node){return None;}
        let candidates=super::snapshot::cpu_recovery_candidates(&window,&usage,None).ok()?;
        let mut matches=0usize;
        for c in &candidates{
            let scope=&c.attempt.scope;
            if scope.node==node&&scope.agent==agent&&scope.epoch==epoch&&scope.mission==issue&&
                files.has_verified_return_for_key(c,Some(key)).ok()?{
                matches+=1;
                if matches>1{return None;}
            }
        }
        Some(matches==1)
    })();
    checked==Some(true)
}
/// Reviewed source candidate only. No live mutation until independent
/// exact-head T2, actual host qualification and explicit ATLAS activation.
pub const FIRST_WINDOWS_MUTATION_ENABLED:bool=false;
/// Inputs from the trusted installer and separately measured host
/// qualification, never from mission text or Hub discovery.
#[derive(Clone,Copy)]
pub struct FixedTurnLimits{
    pub owner_cpu_us:u64,pub memory_bytes:u64,pub rate_basis_points:u32,
    pub processors:u32,pub observe_stop_us:u64,pub burst_accounting_us:u64,
    pub measured_at_ms:u64,pub qualification_expires_at_ms:u64,
    pub consent_expires_at_ms:u64,
}
pub struct FixedTurnIdentity<'a>{
    pub node:&'a str,pub agent:&'a str,pub origin:&'a str,pub handle:&'a str,
    pub epoch:u64,pub authority_deadline:u64,
}
/// Trusted adapter only, bound to the sealed agent credential. The original
/// hold and send intent are persisted by the core before either mutation.
pub trait FirstFixedTurnWire{
    // Trusted native Connect adapter only. Default is deny; an old wire
    // cannot acquire activation by implementing the other operations.
    // This is a library trust boundary, not a remote or public grant API.
    fn activation_matches(&self,_id:&FixedTurnIdentity<'_>,_limits:&FixedTurnLimits,
        _worker:&[u8;32],_now:u64)->bool{false}
    fn claim_once(&mut self,hold:&super::ClaimHold)->std::result::Result<(),ClaimFailure>;
    fn current_binding(&mut self)->std::result::Result<crate::hub_binding::HubBinding,()>;
    /// Tell the Hub that THIS device starts now. The Hub binds the lease to the
    /// device here and refuses a stopped build or owner; no answer = no start.
    fn report_running(&mut self,a:&crate::Attempt)->std::result::Result<(),()>;
    /// Signs exactly what the ledger recorded, with the enrolled device key.
    fn sign_result(&mut self,evidence:&super::execution_proof::CpuUsageEvidence,binding:&crate::hub_binding::HubBinding,
        grant:&crate::admission::AdmissionGrant,return_key:&str,now:u64)
        ->std::result::Result<super::execution_proof::NodeExecutionProof,()>;
    fn submit_once_and_verify(&mut self,c:&crate::Candidate,raw:&[u8],intent:&[u8])->std::result::Result<bool,()>;
}
#[derive(Debug,PartialEq,Eq)]
pub enum FixedTurnResult{Disabled,SubmittedForReview,Interrupted,ReconcileRequired,
    /// The Hub answered the claim with a clear no. Nothing was leased, nothing
    /// ran, and the hold is released.
    Refused}
/// How a claim ended when it did not succeed. Only an answered refusal proves
/// that no lease exists; silence, a cut or a server error prove nothing.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ClaimFailure{Refused,Unknown}
impl InstallationGuard{
    /// Recheck the original allocation under its exclusive ledger lock,
    /// retaining the lock until the new owner policy is durably published.
    /// No network calls, no budget changes. Lock contention fails closed.
    pub fn with_reconciled_owner_allocation<T>(&self,node:&str,now:u64,
        publish:impl FnOnce(u64,u64)->T)->Option<T>{
        let device=WindowsCpuDevice::open(&self.ledger).ok()?;
        let (remaining,end)=device.local_allocation(node,now).ok()?;
        let result=publish(remaining,end);
        drop(device);
        Some(result)
    }
    /// Fresh install only after the original ledger has been published.
    /// Existing or uncertain cursor state is never reset or repaired here.
    pub fn initialize_event_cursor(&self,node:&str,tag:[u8;32],now:u64)->bool{
        self.with_reconciled_owner_allocation(node,now,|_,_|
            EventCursor::acquire(&self.ledger,tag,true).is_ok()).unwrap_or(false)
    }
    pub fn open_event_cursor(&self,tag:[u8;32])->Option<EventCursor>{
        EventCursor::acquire(&self.ledger,tag,false).ok()
    }
    pub fn first_fixed_turn(&self,id:FixedTurnIdentity<'_>,limits:&FixedTurnLimits,
        hold:super::ClaimHold,return_key:&str,wire:&mut impl FirstFixedTurnWire,
        clock:impl FnMut()->u64,safe:impl FnMut()->bool)->FixedTurnResult{
        // Legacy entry is deliberately disabled forever. Only the
        // separately validated per-host path can enter the same engine.
        let _=(id,limits,hold,return_key,wire,clock,safe);
        FixedTurnResult::Disabled
    }
    /// Trusted native Connect adapter, with fresh authenticated per-node
    /// approval, exact local qualification and protected consent. No global
    /// flag, no new worker engine, no override of the original ledger.
    pub fn approved_fixed_turn(&self,id:FixedTurnIdentity<'_>,limits:&FixedTurnLimits,
        hold:super::ClaimHold,return_key:&str,wire:&mut impl FirstFixedTurnWire,
        mut clock:impl FnMut()->u64,mut safe:impl FnMut()->bool,
        owner:&mut dyn FnMut(u64)->bool)->FixedTurnResult{
        let now=clock();
        if now==0||now>=id.authority_deadline||!safe()||
            !wire.activation_matches(&id,limits,&self.release_sha256,now){crate::stage::at("turn.not_cleared");return FixedTurnResult::Disabled;}
        self.first_fixed_turn_inner(id,limits,hold,return_key,wire,clock,safe,owner)
            .unwrap_or(FixedTurnResult::ReconcileRequired)
    }
    fn first_fixed_turn_inner(&self,id:FixedTurnIdentity<'_>,limits:&FixedTurnLimits,
        hold:super::ClaimHold,return_key:&str,wire:&mut impl FirstFixedTurnWire,
        mut clock:impl FnMut()->u64,mut safe:impl FnMut()->bool,
        owner_active:&mut dyn FnMut(u64)->bool)->super::snapshot::Result<FixedTurnResult>{
        use crate::{Attempt,Scope,Budget,worker_contract::CpuProgress};
        use crate::admission::{ProfiledBudget,ProfiledResources,Resources,Observation,Availability,AdmissionGrant,CPU_TIME_US_V1};
        let deny=||StoreError::RecoveryRequired;
        let required=hold.required;
        let valid_key=|k:&str|(8..=80).contains(&k.len())&&k.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'));
        if id.node.is_empty()||id.agent!=hold.agent||id.epoch==0||id.handle.is_empty()||
            required.ai_tokens!=0||required.compute_units==0||required.compute_units>limits.owner_cpu_us||
            !valid_key(&hold.key)||!valid_key(return_key)||return_key==hold.key||!safe(){return Err(deny());}
        crate::stage::at("turn.ledger");let mut d=WindowsCpuDevice::open(&self.ledger)?;
        let now=clock();let (remaining,window_end)=d.local_allocation(id.node,now)?;
        let authority=id.authority_deadline.min(limits.consent_expires_at_ms).min(window_end);
        crate::stage::at("turn.preflight");let q=crate::windows_job::CpuQualification{rate_basis_points:limits.rate_basis_points,
            processors:limits.processors,observe_stop_us:limits.observe_stop_us,
            burst_accounting_us:limits.burst_accounting_us,measured_at_ms:limits.measured_at_ms,
            expires_at_ms:limits.qualification_expires_at_ms};
        let cpu=required.compute_units;
        let owner=Budget{compute_units:remaining.min(limits.owner_cpu_us),ai_tokens:0};
        if cpu>owner.compute_units||now>=authority||
            !crate::windows_job::native::preflight_qualified(limits.memory_bytes,cpu,q,now){return Err(deny());}
        crate::stage::at("turn.worker_file");let image=PinnedFixedImage::open(&self.package,self.release_sha256)?;
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        let resources=|observation|ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{compute:Some(observation),ai:None}};
        let enforced=|o:Observation|resources(Observation{availability:Availability::Available(cpu),
            expires_at_ms:o.expires_at_ms.min(q.expires_at_ms),..o});
        crate::stage::at("turn.idle_sample");
        // The next job right after one: wait the short moment the ledger asks
        // for instead of offering a sample it must refuse.
        while clock()<d.sample_from_ms(){if !safe(){return Err(deny());}std::thread::sleep(std::time::Duration::from_millis(50));}
        let observed=crate::windows_observation::observe(&mut safe).ok_or_else(deny)?;
        let at=clock();
        if at>=authority||!observed.valid_at(at)||q.stop_at(cpu,at).is_none()||!safe(){return Err(deny());}
        // One more lease slot for this unit when the table is full; slots are
        // never deleted and the snapshot size limit stays the guard.
        crate::stage::at("turn.lease_slot");d.ensure_cpu_lease_slot(cpu,at)?;
        crate::stage::at("turn.hold");d.hold_claim(hold.clone(),p(required),p(owner),resources(observed),enforced(observed),at)?;
        let at=clock();
        // No first mutation on stale sample or after local stop. The original
        // hold remains for explicit reconciliation; no automatic retry.
        if at>=authority||!observed.valid_at(at)||!safe(){return Err(deny());}
        crate::stage::at("turn.claim");match wire.claim_once(&hold){
            Ok(())=>{},
            Err(ClaimFailure::Refused)=>{
                d.release_proven_unstarted_claim(&hold.key,clock())?;
                return Ok(FixedTurnResult::Refused);
            }
            Err(ClaimFailure::Unknown)=>return Err(deny()),
        }
        crate::stage::at("turn.binding");let binding=wire.current_binding().map_err(|_|deny())?;
        let at=clock();
        if at>=authority||!safe(){return Err(deny());}
        let scope=Scope{mission:hold.mission.clone(),agent:id.agent.to_owned(),node:id.node.to_owned(),
            lease:binding.lease_id.clone(),epoch:id.epoch,expires_at_ms:binding.expires_at_ms};
        let a=Attempt{scope:scope.clone(),id:1,reservation:required};
        let grant=AdmissionGrant{scope,policy_revision:hold.policy_revision,required,owner_limit:owner,
            allowed:true,expires_at_ms:authority.min(binding.expires_at_ms)};
        crate::stage::at("turn.report_running");wire.report_running(&a).map_err(|_|deny())?;
        crate::stage::at("turn.after_running");
        if clock()>=authority||!safe(){return Err(deny());}
        // Reobserve after claim latency; previous sample is never extended.
        crate::stage::at("turn.idle_sample_2");let observed=crate::windows_observation::observe(&mut safe).ok_or_else(deny)?;
        crate::stage::at("turn.execute");let result=d.execute_fixed_held_candidate(&hold.key,a,&binding,&grant,resources(observed),
            enforced(observed),authority,20_000,image,limits.memory_bytes,q,&mut clock,&mut safe,owner_active)?;
        let c=match result{
            CpuProgress::Candidate(c)=>c,
            CpuProgress::Interrupted=>return Ok(FixedTurnResult::Interrupted),
            CpuProgress::Uncertain=>return Err(deny()),
        };
        crate::stage::at("turn.binding_2");let b=wire.current_binding().map_err(|_|deny())?;
        let now=clock();
        if now>=authority||!safe(){return Err(deny());}
        let evidence=d.usage_evidence(&c)?;
        crate::stage::at("turn.sign");let proof=wire.sign_result(&evidence,&b,&grant,return_key,now).map_err(|_|deny())?;
        let now=clock();
        if now>=authority||!safe(){return Err(deny());}
        crate::stage::at("turn.stage");let raw=d.stage_fixed_return(&b,&grant,id.origin,id.handle,return_key,&proof,now,20_000)?;
        crate::stage::at("turn.binding_3");let b=wire.current_binding().map_err(|_|deny())?;
        let now=clock();
        if now>=authority||!safe(){return Err(deny());}
        crate::stage::at("turn.reserve");d.reserve_fixed_return(&b,&grant,id.origin,id.handle,return_key,&proof,&raw,now,20_000)?;
        let now=clock();
        if now>=authority||b.admission(&grant,now,20_000).is_err()||!safe(){return Err(deny());}
        crate::stage::at("turn.submit");let verified=d.with_reserved_return(&c,|raw,intent|{
            wire.submit_once_and_verify(&c,raw,intent).map(|ok|(ok,super::ed25519_seed::sha256(raw)))
        })?.ok_or_else(deny)?.map_err(|_|deny())?;
        if !verified.0{return Err(deny());}
        // The Hub has the result. Its receipt is kept whatever happened on this
        // computer meanwhile: without it the finished job would hold the computer.
        crate::stage::at("turn.receipt");d.publish_verified_receipt(&c,verified.1)?;
        Ok(FixedTurnResult::SubmittedForReview)
    }
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum InstallStage{
    Fresh,DeviceOnly,ReceiptPresent,LedgerPresent,ReconciliationRequired,
}
impl InstallationGuard{
    /// Local diagnostic only. Empty roots are not proof against external
    /// deletion/rollback. The owner must independently confirm first
    /// installation before explicitly continuing. Never export key bytes.
    pub fn install_stage(&self,slot_tag:&[u8;32])->InstallStage{
        use InstallStage::*;
        let empty=|dir:&Path|std::fs::read_dir(dir).ok().map(|mut it|it.next().is_none());
        let (Some(k),Some(r),Some(l))=(empty(&self.device),empty(&self.receipt),empty(&self.ledger))
            else{return ReconciliationRequired;};
        if *slot_tag==[0;32]{return ReconciliationRequired;}
        if k{return if r&&l{Fresh}else{ReconciliationRequired};}
        let Ok(vault)=super::windows_key::DeviceKeyVault::reopen(&self.device,slot_tag)
            else{return ReconciliationRequired;};
        if !vault.public_key().is_ok_and(|p|p!=[0;32]){return ReconciliationRequired;}
        if r{return if l{DeviceOnly}else{ReconciliationRequired};}
        // A present receipt is NOT a verified sealed record. Staged or
        // interrupted exchange is fenced; normal authenticated recovery
        // must verify the sealed record and the original binding.
        use super::windows_snapshot::absent;
        if !matches!(absent(&self.receipt.join("enrollment.intent")),Ok(false))||
            !matches!(absent(&self.receipt.join("enrollment.sealed")),Ok(false))||
            !matches!(absent(&self.receipt.join("enrollment.next")),Ok(true)){
            return ReconciliationRequired;
        }
        if l{ReceiptPresent}else{LedgerPresent}
    }
    pub fn existing_unpaired_public(&self,slot_tag:&[u8;32])->Option<[u8;32]>{
        if self.install_stage(slot_tag)!=InstallStage::DeviceOnly{return None;}
        let vault=super::windows_key::DeviceKeyVault::reopen(&self.device,slot_tag).ok()?;
        let public=vault.public_key().ok()?;
        (public!=[0;32]).then_some(public)
    }
    /// Fresh installation only, using the existing DPAPI provider.
    /// The three private data roots must be empty. The provider persists
    /// its permanent intent before generating a seed. Never retry or
    /// delete any record on failure.
    pub fn initialize_fresh_device(&self,slot_tag:&[u8;32])->Option<[u8;32]>{
        if *slot_tag==[0;32]||[&self.device,&self.receipt,&self.ledger].iter()
            .any(|dir|!std::fs::read_dir(dir).is_ok_and(|mut it|it.next().is_none())){
            return None;
        }
        let vault=super::windows_key::DeviceKeyVault::initialize(&self.device,slot_tag).ok()?;
        let public=vault.public_key().ok()?;
        (public!=[0;32]).then_some(public)
    }
    /// Explicit first-install operation only. The owner application must
    /// independently authorize the allocation and freshly paired node.
    /// Never invoke on reopen failure. The original create-new lock and
    /// snapshot codec refuse existing or interrupted installations.
    /// Allocation is a local ceiling, NOT a capacity report or work grant.
    pub fn initialize_fresh_ledger(&self,node:&str,cpu_us:u64,starts:u64,
        expires:u64,max_leases:usize)->bool{
        if node.is_empty()||node.len()>256||cpu_us==0||cpu_us>JSON_SAFE_MAX||
            starts==0||expires<=starts||expires>JSON_SAFE_MAX||max_leases==0{
            return false;
        }
        // A first-install ledger root must be completely empty. Keep the
        // existing native permanent marker as the authoritative exclusion.
        // No deletion, repair, fallback or retry after any error.
        if !std::fs::read_dir(&self.ledger).is_ok_and(|mut entries|entries.next().is_none()){
            return false;
        }
        let allocation=crate::admission::ProfiledBudget{
            profile:crate::admission::CPU_TIME_US_V1,
            budget:crate::Budget{compute_units:cpu_us,ai_tokens:0}};
        match WindowsCpuDevice::create(&self.ledger,node.to_owned(),allocation,starts,expires,max_leases){
            Ok(device)=>matches!(device.inspect_existing(node,starts),
                WorkerInspection::InspectedDisabled{remaining_cpu_us,expires_at_ms}
                if remaining_cpu_us==cpu_us&&expires_at_ms==expires),
            Err(_)=>false,
        }
    }
}
/// Counts from the same authenticated node's original locked snapshot.
/// No retry keys, token, result bytes, work grant, or recovery mutation.
#[derive(Debug,PartialEq,Eq)]
pub struct RecoveryInspection{
    pub pending_claim:bool,
    pub active_attempts:usize,
    /// All retained results, including historically verified returns.
    pub candidates:usize,
    /// Only results still requiring authenticated receipt reconciliation.
    pub pending_returns:usize,
    /// Proven stopped, but original lease still fences new work.
    pub stopped_leases_pending:usize,
}
impl InstallationGuard{
    /// Run one read-only historical lookup against the original hold under
    /// the exclusive device lock. No mutation, retry, charge or refund.
    /// The callback is the trusted native Connect adapter.
    pub fn with_original_claim<R>(&self,node:&str,agent:&str,
        read:impl FnOnce(&super::ClaimHold)->R)->Option<R>{
        if node.is_empty()||agent.is_empty(){return None;}
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.leases.values().any(|c|
            c.active.is_some()||c.scope.agent!=agent||c.scope.node!=node){
            return None;
        }
        // Historical completed candidates remain in the ledger. Only
        // an unverified return, not an exact positive durable receipt,
        // prevents recovery of the next original claim.
        for candidate in super::snapshot::cpu_recovery_candidates(&window,&usage,None).ok()?{
            if !files.is_closed(&candidate).ok()?{return None;}
        }
        let hold=window.pending_claim()?;
        if hold.agent!=agent||hold.required.ai_tokens!=0||hold.required.compute_units==0{return None;}
        Some(read(hold))
    }
    /// Recover only a pending event whose original immutable return key
    /// and verified receipt identify exactly one candidate in this ledger.
    /// A terminal-looking ledger, an unrelated receipt or missing intent
    /// is NOT evidence of completion. No remote mutation, reset or replay.
    pub fn has_verified_event_return(&self,node:&str,agent:&str,epoch:u64,issue:&str,key:&str)->bool{
        verified_event_return(&self.ledger,node,agent,epoch,issue,key)
    }
    /// How the message that began a job ends, by this ledger alone.
    pub fn event_end(&self,node:&str,agent:&str,epoch:u64,issue:&str,claim_key:&str,return_key:&str)->super::recovery::EventEnd{
        use super::recovery::{event_end,Closed,EventEnd};
        let returned=self.has_verified_event_return(node,agent,epoch,issue,return_key);
        (||{
            let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
            let (window,_)=files.inspect_recovery(true).ok()?;
            if window.node_id()!=node||window.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node){return None;}
            let mut closed=std::collections::BTreeMap::new();
            for c in window.leases.values().filter_map(|c|c.candidate.as_ref()){
                let how=if files.is_lost(c).ok()?{Closed::Lost}else if files.has_verified_return(c).ok()?{Closed::Returned}else{continue;};
                closed.insert(c.attempt.scope.lease.clone(),how);
            }
            Some(event_end(&window,issue,returned,files.is_given_up(claim_key).ok()?,|l|closed.get(l).copied()))
        })().unwrap_or(EventEnd::Open)
    }
    /// The lease of this mission's stopped unit, to be given back to the Hub.
    pub fn stopped_lease(&self,mission:&str,now:u64)->Option<String>{
        WindowsCpuDevice::open(&self.ledger).ok()?.stopped_lease(mission,now)
    }
    /// The Hub said it has it back.
    pub fn lease_given_back(&self,lease:&str,now:u64)->bool{
        WindowsCpuDevice::open(&self.ledger).and_then(|mut d|d.lease_given_back(lease,now)).is_ok()
    }
    /// Settle a unit or a claim that a cut left behind. Ok(None): free;
    /// Ok(Some(t)): the Hub's lease may stand until then.
    pub fn settle_cut(&self,node:&str,agent:&str,now:u64)->Result<Option<u64>,()>{
        WindowsCpuDevice::settle_cut(&self.ledger,node,agent,now).map_err(|_|())
    }
    /// Results that have neither a receipt nor an end here: (lease, end of the lease).
    pub fn owed_returns(&self,node:&str,agent:&str)->Option<Vec<(String,u64)>>{
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node){return None;}
        let mut out=Vec::new();
        for c in super::snapshot::cpu_recovery_candidates(&window,&usage,None).ok()?{
            if !files.is_closed(&c).ok()?{out.push((c.attempt.scope.lease.clone(),c.attempt.scope.expires_at_ms));}
        }
        Some(out)
    }
    /// The caller has the Hub's word and the shared rule's answer (`day::Owed::Lost`).
    pub fn close_as_lost(&self,node:&str,agent:&str,lease:&str)->bool{
        (||{
            let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
            let (window,usage)=files.inspect_recovery(true).ok()?;
            if window.node_id()!=node{return None;}
            let all=super::snapshot::cpu_recovery_candidates(&window,&usage,None).ok()?;
            let c=all.iter().find(|c|c.attempt.scope.lease==lease&&c.attempt.scope.agent==agent)?;
            files.record_lost(c).ok()
        })().is_some()
    }
    /// Existing exact candidate and its original private send intent only.
    /// None inside Some means no original intent; no synthetic submission.
    pub fn with_original_return<R>(&self,node:&str,agent:&str,lease:&str,
        read:impl FnOnce(&crate::Candidate,&[u8],&[u8])->R)->Option<Option<R>>{
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.pending_claim().is_some()||window.leases.values().any(|c|
            c.active.is_some()||c.scope.agent!=agent||c.scope.node!=node){return None;}
        let candidates=super::snapshot::cpu_recovery_candidates(&window,&usage,None).ok()?;
        let c=candidates.iter().find(|c|c.attempt.scope.lease==lease)?;
        files.with_return_spool(c,|raw,intent|read(c,raw,intent)).ok()
    }
    /// Trusted native adapter only: called after a positive authenticated
    /// historical receipt, never from the command arguments or mission.
    /// Re-lock the original ledger, prove candidate and both bytes unchanged,
    /// then publish the canonical receipt without changing any budget.
    pub fn record_verified_return(&self,node:&str,agent:&str,expected:&crate::Candidate,
        raw_sha:[u8;32],intent_sha:[u8;32])->bool{
        let result=(||{
            let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
            let (window,usage)=files.inspect_recovery(true).ok()?;
            if window.node_id()!=node||window.pending_claim().is_some()||
                window.leases.values().any(|c|c.active.is_some()||c.scope.agent!=agent||c.scope.node!=node){return None;}
            let candidates=super::snapshot::cpu_recovery_candidates(&window,&usage,None).ok()?;
            let c=candidates.iter().find(|c|*c==expected)?;
            files.with_return_spool(c,|raw,intent|{
                if super::ed25519_seed::sha256(raw)!=raw_sha||super::ed25519_seed::sha256(intent)!=intent_sha{
                    return None;
                }
                let name=super::return_journal::return_name(c).ok()?;
                let bytes=super::return_journal::encode_verified_receipt(c,raw_sha).ok()?;
                files.publish_return_record(&format!("{name}.receipt"),bytes.as_bytes()).ok()
            }).ok().flatten().flatten()
        })();
        result.is_some()
    }
    /// Explicit local allocation renewal only. Trusted owner host verifies
    /// fresh consent and sealed node/agent status before calling. Reopen the
    /// original locked ledger, never initialize or repair on failure.
    /// No capacity report, lease, launch permission or remote mutation.
    pub fn renew_original_allocation(&self,node:&str,agent:&str,cpu_us:u64,
        expires:u64,new_slots:usize,authority_deadline:u64,mut clock:impl FnMut()->u64)->bool{
        let Ok(mut device)=WindowsCpuDevice::open(&self.ledger)else{return false;};
        let now=clock();
        if now==0||now>=authority_deadline||expires<=now{return false;}
        device.renew_reconciled_allocation(node,agent,now,expires,cpu_us,new_slots,now).is_ok()
    }
    /// Open (or adopt) the UTC day's window before a unit through the one
    /// shared day rule. One window per day, never more than the agreement's
    /// CPU, never past its end, and only with every earlier result receipted.
    pub fn open_day_allowance(&self,node:&str,agent:&str,now:u64,until:u64,daily:u64)->Option<super::day::DayOutcome>{
        if node.is_empty()||agent.is_empty()||now==0{return None;}
        let mut device=WindowsCpuDevice::open(&self.ledger).ok()?;
        device.open_day_allocation(node,agent,now,until,daily).ok()
    }
    pub fn inspect_original_recovery(&self,node:&str,agent:&str,now:u64)->Option<RecoveryInspection>{
        if node.is_empty()||agent.is_empty(){return None;}
        let files=super::windows_snapshot::SnapshotFiles::acquire_private_installer_directory(&self.ledger,false).ok()?;
        let (window,usage)=files.inspect_recovery(true).ok()?;
        if window.node_id()!=node||window.claim_hold.as_ref().is_some_and(|h|h.agent!=agent)||
            window.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node){
            return None;
        }
        if now==0||now<window.last_now_ms||now<window.starts_at_ms{return None;}
        let candidates=super::snapshot::cpu_recovery_candidates(&window,&usage,None).ok()?;
        let mut pending_returns=0;
        for c in &candidates{
            if !files.is_closed(c).ok()?{pending_returns+=1;}
        }
        let stopped_leases_pending=window.leases.values().filter(|c|
            c.phase==super::Phase::Ready&&c.last_id>0&&c.active.is_none()&&
            c.candidate.is_none()&&c.scope.expires_at_ms>now).count();
        Some(RecoveryInspection{pending_claim:window.claim_hold.is_some(),
            active_attempts:window.leases.values().filter(|c|c.active.is_some()).count(),
            candidates:candidates.len(),pending_returns,stopped_leases_pending})
    }
}
#[derive(Debug,PartialEq,Eq)]
pub enum WorkerInspection{
    UnverifiedInstallation,RecoveryRequired,WrongNode,ClosedWindow,
    CandidatePending,NoCapacity,ImageUnverified,
    // NOT a capability. Actual signed provenance, measured CPU envelope,
    // independent gates, Hub compatibility and live local grants still apply.
    InspectedDisabled{remaining_cpu_us:u64,expires_at_ms:u64},
}
pub fn inspect_installed_worker(ledger:&Path,package:&Path,release_sha256:&[u8;32],
    expected_node:&str,now:u64)->WorkerInspection{
    use WorkerInspection::*;
    if expected_node.is_empty()||expected_node.len()>256||now==0||now>JSON_SAFE_MAX||
        ledger==package||ledger.starts_with(package)||package.starts_with(ledger){
        return UnverifiedInstallation;
    }
    let d=match WindowsCpuDevice::open(ledger){
        Ok(v)=>v,
        Err(StoreError::RecoveryRequired)=>return RecoveryRequired,
        Err(_)=>return UnverifiedInstallation
    };
    let status=d.inspect_existing(expected_node,now);
    if !matches!(status,InspectedDisabled{..}){return status;}
    // Retain both exclusive ledger lock and pinned image while inspecting.
    // Neither guard nor an executable path leaves this function.
    let _image=match PinnedFixedImage::open(package,*release_sha256){
        Ok(v)=>v,Err(_)=>return ImageUnverified,
    };
    status
}
