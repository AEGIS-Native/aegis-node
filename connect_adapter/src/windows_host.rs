//! Source-only Windows installer/host composition. No service, daemon,
//! scheduled task, public signer, remote claim or worker activation.
//! The caller is the trusted owner application; paths/slot/hash/selection
//! must originate in an independently verified installation, not a mission.
use crate::{windows_browser::{self,Selection},personal_enrollment::EnrollError,
    node_enrollment::{EnrollmentBinding,StatusEvidence},
    device_authority::verified_status_deadline};
use aegis_node_core::device::windows_runtime::{inspect_installed_worker,WorkerInspection,
    inspect_installation_roots,InstallationGuard,RecoveryInspection};
use std::path::PathBuf;
pub use crate::windows_cancel::PairCancellation;
pub use crate::exact_cpu_contract::ExactCpuSelection;
pub use crate::claim_receipt::ClaimReceipt;
pub use crate::return_receipt::ReturnState;
pub use crate::windows_event_turn::WakeResult;
pub use aegis_node_core::device::windows_runtime::InstallStage;

pub struct WindowsInstallation{
    pub key_dir:PathBuf,
    pub receipt_dir:PathBuf,
    pub ledger_dir:PathBuf,
    pub worker_dir:PathBuf,
    pub slot_tag:[u8;32],
    pub worker_release_sha256:[u8;32],
    pub owner:String,
    pub agent:String,
    pub label:String,
}
#[derive(Debug,PartialEq,Eq)]
pub enum HostError{Configuration,Cancelled,PairingUnverified,StatusUnverified,InitialLedgerUnverified,InitialDeviceUnverified,RenewalUnverified}
#[derive(Debug)]
pub struct HostInspection{
    pub binding:EnrollmentBinding,
    pub node_status:StatusEvidence,
    pub agent_credential_id:String,
    pub agent_expires_at_ms:u64,
    pub worker:WorkerInspection,
    pub selected:Option<ExactCpuSelection>,
    pub recovery:Option<RecoveryInspection>,
}
impl HostInspection{
    // No capability publication or worker launch until Hub accepts the
    // bounded CPU semantics and independent installation/runtime gates pass.
    pub const fn execution_enabled(&self)->bool{false}
}
/// Explicit installer-selected initial allocation, never a default or
/// a value inferred from host capacity, mission requirements or Hub data.
pub struct InitialCpuAllocation{pub cpu_us:u64,pub expires_at_ms:u64,pub max_leases:usize}
impl InitialCpuAllocation{
    pub fn valid_at(&self,now:u64)->bool{
        use aegis_node_core::admission::JSON_SAFE_MAX;
        now>0&&now<self.expires_at_ms&&self.expires_at_ms<=JSON_SAFE_MAX&&
            self.cpu_us>0&&self.cpu_us<=JSON_SAFE_MAX&&self.max_leases>0
    }
}
fn event_tag(slot:&[u8;32],id:&crate::device_authority::DeviceIdentity)->[u8;32]{
    let mut data=b"aegis.windows.event-cursor.v1\0".to_vec();
    data.extend_from_slice(slot);
    for value in [&id.origin,&id.owner,&id.node]{
        data.extend_from_slice(value.as_bytes());data.push(0);
    }
    if let Some(agent)=&id.agent{data.extend_from_slice(agent.as_bytes());}
    data.push(0);data.extend_from_slice(&id.key_generation.to_le_bytes());
    data.extend_from_slice(&id.public_key_fingerprint);
    aegis_node_core::device::windows_key::DeviceKeyVault::sha256(&data)
}
pub struct WindowsHost{installation:WindowsInstallation,_guard:InstallationGuard,
    fresh_pairing:Option<EnrollmentBinding>,
    // One conservative latch per owner host; never reset between turns.
    power_recovery:aegis_node_core::windows_power::PowerRecovery}
impl WindowsHost{
    pub fn open_installation(installation:WindowsInstallation)->Result<Self,HostError>{
        let dirs=[&installation.key_dir,&installation.receipt_dir,&installation.ledger_dir,&installation.worker_dir];
        for (i,p) in dirs.iter().enumerate(){
            if !p.is_absolute()||dirs.iter().skip(i+1).any(|q|p==q||p.starts_with(q)||q.starts_with(p)){
                return Err(HostError::Configuration);
            }
        }
        if installation.slot_tag==[0;32]||installation.worker_release_sha256==[0;32]||
            !crate::node_enrollment::id(&installation.owner,"own_")||
            !crate::node_enrollment::id(&installation.agent,"agt_")||
            installation.label.trim().is_empty()||installation.label.encode_utf16().count()>80||
            installation.label.chars().any(|c|c.is_control()||matches!(c,'<'|'>')){
            return Err(HostError::Configuration);
        }
        // All four roots must already exist. Fail before any OAuth or Hub
        // call on a physical alias, unsafe ACL, reparse or wrong image hash.
        let guard=inspect_installation_roots(&installation.key_dir,&installation.receipt_dir,
            &installation.ledger_dir,&installation.worker_dir,installation.worker_release_sha256)
            .ok_or(HostError::Configuration)?;
        Ok(Self{installation,_guard:guard,fresh_pairing:None,
            power_recovery:aegis_node_core::windows_power::PowerRecovery::default()})
    }
    pub fn install_stage(&self)->InstallStage{
        self._guard.install_stage(&self.installation.slot_tag)
    }
    /// Explicit owner-confirmed continuation of a never-exchanged initial
    /// device. No initialize call, no old code replay, no ledger reset.
    /// Requires intact original namespace and no previous exchange or
    /// deleted receipt/ledger, attested by the local owner.
    pub fn resume_unpaired_install(&mut self,window:usize,allocation:InitialCpuAllocation,
        mut clock:impl FnMut()->u64,cancel:&PairCancellation)->Result<(),HostError>{
        if cancel.cancelled(){return Err(HostError::Cancelled);}
        if !allocation.valid_at(clock()){return Err(HostError::Configuration);}
        let public=self._guard.existing_unpaired_public(&self.installation.slot_tag)
            .ok_or(HostError::InitialDeviceUnverified)?;
        self.complete_initial_pair(public,window,allocation,clock,cancel)
    }
    /// Explicit first install on previously validated empty private roots.
    /// No key is generated by open, recovery or ordinary pairing.
    pub fn install_and_pair(&mut self,window:usize,allocation:InitialCpuAllocation,
        mut clock:impl FnMut()->u64,cancel:&PairCancellation)->Result<(),HostError>{
        if cancel.cancelled(){return Err(HostError::Cancelled);}
        if !allocation.valid_at(clock()){return Err(HostError::Configuration);}
        // Preserve a fresh key even if the browser is later cancelled.
        // It is a partial install, never silently reset or regenerated.
        let public=self._guard.initialize_fresh_device(&self.installation.slot_tag)
            .ok_or(HostError::InitialDeviceUnverified)?;
        self.complete_initial_pair(public,window,allocation,clock,cancel)
    }
    fn complete_initial_pair(&mut self,public:[u8;32],window:usize,allocation:InitialCpuAllocation,
        mut clock:impl FnMut()->u64,cancel:&PairCancellation)->Result<(),HostError>{
        let binding=self.pair_cancellable(window,&mut clock,cancel)?;
        if binding.public_key_b64!=crate::node_pop::base64(&public){
            self.fresh_pairing=None;
            return Err(HostError::InitialDeviceUnverified);
        }
        self.initialize_after_fresh_pairing(allocation,clock)
    }
    fn selection(&self)->Selection<'_>{Selection{owner:&self.installation.owner,
        agent:&self.installation.agent,label:&self.installation.label}}
    /// Explicit interactive owner action on a host worker thread, not UI
    /// event-loop thread. HWND must be the app's own top-level window.
    /// Do not retry on failure: uncertain OAuth mutations require reconciliation.
    /// This method never initializes or replaces an existing key or ledger.
    pub fn pair_once(&mut self,window:usize,clock:impl FnMut()->u64)->Result<EnrollmentBinding,HostError>{
        self.pair_cancellable(window,clock,&PairCancellation::new())
    }
    pub fn pair_cancellable(&mut self,window:usize,clock:impl FnMut()->u64,
        cancel:&PairCancellation)->Result<EnrollmentBinding,HostError>{
        if cancel.cancelled(){return Err(HostError::Cancelled);}
        // No new OAuth transaction if a receipt or ledger already exists.
        // In particular, a missing/staged/uncertain receipt never means
        // permission to re-enroll the same device.
        self.fresh_pairing=None;
        if self.install_stage()!=InstallStage::DeviceOnly{return Err(HostError::PairingUnverified);}
        let i=&self.installation;
        let receipt=windows_browser::pair_native(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,window as *mut std::ffi::c_void,clock,cancel)
            .map_err(|_|if cancel.cancelled(){HostError::Cancelled}else{HostError::PairingUnverified})?;
        self.fresh_pairing=Some(receipt.binding.clone());
        Ok(receipt.binding)
    }
    /// Same-process one-shot first-install continuation after successful
    /// pairing. Recovered/previous receipts cannot create a replacement
    /// ledger. The owner explicitly supplies the allocation; no activation.
    /// Consume the fresh ticket even on failure; reconcile, do not retry.
    pub fn initialize_after_fresh_pairing(&mut self,allocation:InitialCpuAllocation,
        mut clock:impl FnMut()->u64)->Result<(),HostError>{
        let original=self.fresh_pairing.take().ok_or(HostError::InitialLedgerUnverified)?;
        if !allocation.valid_at(clock()){return Err(HostError::InitialLedgerUnverified);}
        let i=&self.installation;
        let (r,e)=windows_browser::recover_native(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,&mut clock).map_err(|_|HostError::StatusUnverified)?;
        let now=clock();
        if original.identity!=r.binding.identity||original.platform!=r.binding.platform||
            original.credential_id!=r.binding.credential_id||
            original.public_key_b64!=r.binding.public_key_b64||original.expires_at_ms!=r.binding.expires_at_ms||
            verified_status_deadline(&r.binding,&e,20_000,now).is_none()||
            allocation.expires_at_ms<=now||allocation.expires_at_ms>r.binding.expires_at_ms||
            allocation.expires_at_ms>r.agent_expires_at_ms||
            !self._guard.initialize_fresh_ledger(&r.binding.identity.node,allocation.cpu_us,now,
                allocation.expires_at_ms,allocation.max_leases){
            return Err(HostError::InitialLedgerUnverified);
        }
        // The cursor is bound to this original enrollment and private slot.
        // Failure preserves the original ledger; do not repeat installation.
        if !self._guard.initialize_event_cursor(&r.binding.identity.node,
            event_tag(&i.slot_tag,&r.binding.identity),clock()){
            return Err(HostError::InitialLedgerUnverified);
        }
        Ok(())
    }
    /// Explicit owner-confirmed local renewal, not a new pairing or work
    /// grant. The caller is the trusted interactive installer. A new window
    /// may start only after the old one ended and all receipts reconcile.
    pub fn renew_owner_allocation(&mut self,allocation:InitialCpuAllocation,
        confirm:impl FnOnce(&InitialCpuAllocation)->bool,mut clock:impl FnMut()->u64)->Result<(),HostError>{
        if !allocation.valid_at(clock()){return Err(HostError::Configuration);}
        if !confirm(&allocation){return Err(HostError::Cancelled);}
        let i=&self.installation;
        let (r,e)=windows_browser::recover_native(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,&mut clock).map_err(|_|HostError::StatusUnverified)?;
        let now=clock();
        let deadline=verified_status_deadline(&r.binding,&e,20_000,now)
            .ok_or(HostError::StatusUnverified)?.min(r.agent_expires_at_ms);
        if !allocation.valid_at(now)||now>=deadline||
            r.binding.identity.agent.as_deref()!=Some(i.agent.as_str())||
            r.binding.identity.owner!=i.owner||
            allocation.expires_at_ms>r.binding.expires_at_ms||
            allocation.expires_at_ms>r.agent_expires_at_ms{
            return Err(HostError::RenewalUnverified);
        }
        if !self._guard.renew_original_allocation(&r.binding.identity.node,&i.agent,
            allocation.cpu_us,allocation.expires_at_ms,allocation.max_leases,deadline,clock){
            return Err(HostError::RenewalUnverified);
        }
        Ok(())
    }
    /// Fresh sealed receipt + exact remote node status, then inspect the
    /// original CPU ledger and pinned Worker package. No implicit pairing,
    /// claim, candidate submission, new allocation or recovery mutation.
    /// A previous result must not be used as cached authority.
    pub fn recover_and_inspect(&mut self,clock:impl FnMut()->u64,
        status_max_age_ms:u64)->Result<HostInspection,HostError>{
        self.inspect_selected(None,clock,status_max_age_ms)
    }
    /// Explicit historical lookup, with no remote mutation and no
    /// locally synthesized receipt. UNKNOWN leaves the original hold.
    pub fn recover_claim_receipt(&mut self,clock:impl FnMut()->u64)->Result<ClaimReceipt,HostError>{
        let i=&self.installation;
        windows_browser::recover_claim(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,clock,&self._guard).map_err(|_|HostError::StatusUnverified)
    }
    /// Historical receipt only: original candidate, original immutable
    /// spool and send intent, same sealed identity. No write or settlement.
    pub fn recover_return_receipt(&mut self,lease:&str,clock:impl FnMut()->u64)->Result<ReturnState,HostError>{
        let i=&self.installation;
        windows_browser::recover_return(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,clock,&self._guard,lease,false).map_err(|_|HostError::StatusUnverified)
    }
    /// Explicit local receipt recording after a fresh authenticated
    /// historical read. Does not submit, accept, release, or refund work.
    pub fn settle_return_receipt(&mut self,lease:&str,clock:impl FnMut()->u64)->Result<ReturnState,HostError>{
        let i=&self.installation;
        windows_browser::recover_return(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,clock,&self._guard,lease,true).map_err(|_|HostError::StatusUnverified)
    }
    /// Source candidate: exact owner-selected fixed workload only.
    /// Not exposed through CLI. The trusted caller must independently verify
    /// signed release, real qualification, consent source and the fixed
    /// workload's mission criteria. Core gate stays disabled until T2/GO.
    // Separate owner-confirmed policy generation, bounded by the original
    // local allocation and exact authenticated identity. No mutation of
    // enrollment or CPU ledger and no Worker execution.
    pub fn create_owner_consent(&mut self,reauthorize:bool,cpu_us:u64,expires_at_ms:u64,
        confirm:impl FnOnce(u64,u64)->bool,clock:impl Fn()->u64)->Result<(),HostError>{
        let before=clock();
        if before==0||cpu_us==0||cpu_us>aegis_node_core::admission::JSON_SAFE_MAX||
            expires_at_ms<=before||expires_at_ms>aegis_node_core::admission::JSON_SAFE_MAX{
            return Err(HostError::Configuration);
        }
        // Ask the owner before the status read, not during its 20 s freshness
        // window. Fresh identity/ledger verification follows confirmation.
        if !confirm(cpu_us,expires_at_ms){return Err(HostError::Cancelled);}
        let v=self.inspect_selected(None,&clock,20_000)?;
        let WorkerInspection::InspectedDisabled{remaining_cpu_us,expires_at_ms:window_end}=v.worker
            else{return Err(HostError::InitialLedgerUnverified);};
        let now=clock();
        if cpu_us==0||cpu_us>remaining_cpu_us||expires_at_ms<=now||expires_at_ms>window_end||
            expires_at_ms>v.binding.expires_at_ms||expires_at_ms>v.agent_expires_at_ms||
            verified_status_deadline(&v.binding,&v.node_status,20_000,now).is_none(){
            return Err(HostError::Configuration);
        }
        let at=clock();
        if now<before||at<now||at>=expires_at_ms||verified_status_deadline(&v.binding,&v.node_status,20_000,at).is_none(){
            return Err(HostError::StatusUnverified);
        }
        // Prevent a race with claim/reconciliation between the earlier
        // read-only inspection and publication of a new generation.
        self._guard.with_reconciled_owner_allocation(&v.binding.identity.node,at,|remaining,end|{
            let finished=clock();
            if finished<at||finished>=expires_at_ms||cpu_us>remaining||expires_at_ms>end||
                verified_status_deadline(&v.binding,&v.node_status,20_000,finished).is_none(){
                return Err(HostError::StatusUnverified);
            }
            crate::windows_owner_consent::create(&self.installation.receipt_dir,&self.installation.slot_tag,
                &v.binding.identity,&self.installation.agent,cpu_us,expires_at_ms,finished,reauthorize)
                .map_err(|_|HostError::Configuration)
        }).ok_or(HostError::InitialLedgerUnverified)?
    }
    /// Stop needs no live Hub access and never clears old policy or history.
    pub fn stop_owner_consent(receipt:&std::path::Path,slot:&[u8;32],owner:&str,agent:&str)->Result<(),HostError>{
        crate::windows_owner_consent::stop(receipt,slot,owner,agent).map_err(|_|HostError::Configuration)
    }
    pub fn first_fixed_turn<T>(&mut self,issue:&str,claim_key:&str,return_key:&str,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,stop_clear:impl FnMut()->bool)
        ->Result<aegis_node_core::device::windows_runtime::FixedTurnResult,HostError>
    where T:Fn()->u64+Copy{
        // Old entry remains disabled, regardless of caller arguments.
        let _=(issue,claim_key,return_key,limits,power_policy,clock,stop_clear);
        Ok(aegis_node_core::device::windows_runtime::FixedTurnResult::Disabled)
    }
    /// One explicit owner-selected turn. Fresh approval, original evidence,
    /// original ledger and protected local consent are required on every call.
    pub fn approved_fixed_turn<T>(&mut self,evidence_dir:&std::path::Path,
        issue:&str,claim_key:&str,return_key:&str,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,mut stop_clear:impl FnMut()->bool)
        ->Result<aegis_node_core::device::windows_runtime::FixedTurnResult,HostError>
    where T:Fn()->u64+Copy{
        use aegis_node_core::device::windows_runtime::FixedTurnResult;
        use crate::device_authority::DeviceConsentSource;
        if !stop_clear(){return Ok(FixedTurnResult::Disabled);}
        let evidence=crate::windows_trial_evidence::load_running_trial(evidence_dir,clock())
            .ok_or(HostError::Configuration)?;
        let worker:String=self.installation.worker_release_sha256.iter().map(|b|format!("{b:02x}")).collect();
        if evidence.worker_sha256!=worker{return Ok(FixedTurnResult::Disabled);}
        // Check current power before any remote read/claim. Retain the
        // same recovery state through this turn and the next turn.
        if self.power_recovery.check(power_policy,aegis_node_core::windows_power::observe()).is_err(){
            return Ok(FixedTurnResult::Interrupted);
        }
        let i=&self.installation;
        let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
            .map_err(|_|HostError::Configuration)?;
        let signals=crate::windows_stream_signal::Signals::stop_only(source.stop_directory())
            .map_err(|_|HostError::Configuration)?;
        let consent=source.current_cpu_time(&i.agent).filter(|_|signals.clear()).ok_or(HostError::Configuration)?;
        let deadline=consent.expires_at_ms.min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms);
        let fence=crate::windows_https::RequestFence::new(&signals,deadline.saturating_sub(clock()))
            .map_err(|_|HostError::Configuration)?;
        let selection=Selection{owner:&i.owner,agent:&i.agent,label:&i.label};
        windows_browser::approved_fixed_turn(selection,&i.receipt_dir,&i.key_dir,&i.slot_tag,
            &self._guard,issue,claim_key,return_key,limits,&evidence,power_policy,&mut self.power_recovery,&mut source,clock,&fence,
            ||fence.clear()&&stop_clear())
            .map_err(|_|HostError::StatusUnverified)
    }
    /// Process one trusted stream hint (or drain its confirmed head).
    /// No timer, no retry on uncertainty, and no network on a stale hint.
    /// The protected consent provides the original cursor identity before
    /// the fresh remote binding is checked inside the single turn callback.
    pub fn wake_once<T>(&mut self,evidence_dir:&std::path::Path,hint:Option<u64>,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,stop_clear:impl FnMut()->bool)->Result<WakeResult,HostError>
    where T:Fn()->u64+Copy{
        self.wake_once_in_generation(evidence_dir,hint,limits,power_policy,clock,None,None,stop_clear)
    }
    fn wake_once_in_generation<T>(&mut self,evidence_dir:&std::path::Path,hint:Option<u64>,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,generation:Option<&std::path::Path>,session_fence:Option<&crate::windows_https::RequestFence<'_>>,
        mut stop_clear:impl FnMut()->bool)->Result<WakeResult,HostError>
    where T:Fn()->u64+Copy{
        use crate::device_authority::DeviceConsentSource;
        if hint.is_none(){return Ok(WakeResult::Idle);}
        if !stop_clear(){return Ok(WakeResult::ReconcileRequired);}
        let i=&self.installation;
        let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
            .map_err(|_|HostError::Configuration)?;
        if generation.is_some_and(|g|g!=source.stop_directory()){return Ok(WakeResult::ReconcileRequired);}
        let consent=source.current_cpu_time(&i.agent).ok_or(HostError::Configuration)?;
        let mut cursor=self._guard.open_event_cursor(event_tag(&i.slot_tag,&consent.identity))
            .ok_or(HostError::InitialLedgerUnverified)?;
        let Some(after)=cursor.confirmed()else{return Ok(WakeResult::ReconcileRequired);};
        if hint.is_some_and(|seq|seq<=after){return Ok(WakeResult::AlreadyConfirmed);}
        let evidence=crate::windows_trial_evidence::load_running_trial(evidence_dir,clock())
            .ok_or(HostError::Configuration)?;
        let worker:String=i.worker_release_sha256.iter().map(|b|format!("{b:02x}")).collect();
        if evidence.worker_sha256!=worker||self.power_recovery.check(power_policy,aegis_node_core::windows_power::observe()).is_err(){
            return Ok(WakeResult::ReconcileRequired);
        }
        let local_signals=if session_fence.is_none(){Some(crate::windows_stream_signal::Signals::stop_only(source.stop_directory())
            .map_err(|_|HostError::Configuration)?)}else{None};
        let deadline=consent.expires_at_ms.min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms);
        let duration=deadline.saturating_sub(clock());
        let fence=match session_fence{
            Some(parent)=>parent.bounded(duration),
            None=>crate::windows_https::RequestFence::new(local_signals.as_ref().ok_or(HostError::Configuration)?,duration),
        }.map_err(|_|HostError::Configuration)?;
        let selection=Selection{owner:&i.owner,agent:&i.agent,label:&i.label};
        windows_browser::approved_event(selection,&i.receipt_dir,&i.key_dir,&i.slot_tag,&self._guard,
            &consent.identity,&mut cursor,hint,limits,&evidence,power_policy,&mut self.power_recovery,
            &mut source,clock,&fence,||fence.clear()&&stop_clear()).map_err(|_|HostError::StatusUnverified)
    }
    /// Existing event receiver drives this continuation, not an idle timer.
    /// Each turn rechecks protected consent, power, activation, cursor and
    /// original ledger. No replay after an uncertain or unhandled event.
    pub fn wake_batch<T>(&mut self,evidence_dir:&std::path::Path,hint:Option<u64>,max_turns:u8,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,mut stop_clear:impl FnMut()->bool)->Result<WakeResult,HostError>
    where T:Fn()->u64+Copy{
        use crate::device_authority::DeviceConsentSource;
        use aegis_node_core::admission::JSON_SAFE_MAX;
        let Some(head)=hint else{return Ok(WakeResult::Idle);};
        if head==0||head>JSON_SAFE_MAX||!(1..=16).contains(&max_turns)||!stop_clear(){
            return Ok(WakeResult::ReconcileRequired);
        }
        // One explicit batch is one owner-consent generation. Reauthorization
        // cannot revive a stopped batch; each child inherits its deadline.
        let (generation,signals,deadline)={
            let i=&self.installation;
            let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
                .map_err(|_|HostError::Configuration)?;
            let signals=crate::windows_stream_signal::Signals::stop_only(source.stop_directory())
                .map_err(|_|HostError::Configuration)?;
            let consent=source.current_cpu_time(&i.agent).filter(|_|signals.clear()).ok_or(HostError::Configuration)?;
            (source.stop_directory().to_owned(),signals,consent.expires_at_ms.min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms))
        };
        let fence=crate::windows_https::RequestFence::new(&signals,deadline.saturating_sub(clock()))
            .map_err(|_|HostError::Configuration)?;
        let mut session_limits=limits;
        session_limits.consent_expires_at_ms=session_limits.consent_expires_at_ms.min(deadline);
        crate::windows_event_turn::drain_hint(Some(head),max_turns,|seq|
            self.wake_once_in_generation(evidence_dir,Some(seq),session_limits,power_policy,clock,
                Some(&generation),Some(&fence),||fence.clear()&&stop_clear()))
    }
    /// One owner-authorized event session with real network notifications.
    /// Every reconnect reopens the original sealed identity and durable
    /// cursor. Unknown mutation/receipt outcomes never enter reconnect.
    pub fn run_event_stream<T>(&mut self,evidence_dir:&std::path::Path,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,mut stop_clear:impl FnMut()->bool)->Result<WakeResult,HostError>
    where T:Fn()->u64+Copy{
        use crate::device_authority::DeviceConsentSource;
        use crate::windows_https::StreamRead;
        use std::time::{Instant,Duration};
        if !stop_clear(){return Ok(WakeResult::Idle);}
        let (signals,generation,identity,mut expiry)={
            let i=&self.installation;
            let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
                .map_err(|_|HostError::Configuration)?;
            let signals=crate::windows_stream_signal::Signals::new(source.stop_directory())
                .map_err(|_|HostError::Configuration)?;
            let consent=source.current_cpu_time(&i.agent).filter(|_|signals.clear())
                .ok_or(HostError::Configuration)?;
            (signals,source.stop_directory().to_owned(),consent.identity,consent.expires_at_ms.min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms))
        };
        let mut retry_budget=crate::windows_event_turn::ReconnectBudget::new();
        let mut last_clock=clock();
        let started=Instant::now();
        let original_duration=Duration::from_millis(expiry.saturating_sub(last_clock));
        let mut remaining=|at:u64,expiry:u64|->u64{
            if at<last_clock{return 0;}
            last_clock=at;
            let monotonic=original_duration.saturating_sub(started.elapsed()).as_millis().min(u64::MAX as u128) as u64;
            expiry.saturating_sub(at).min(monotonic)
        };
        loop{
            if remaining(clock(),expiry)==0||!signals.clear()||!stop_clear(){return Ok(WakeResult::Idle);}
            let opened={
                let i=&self.installation;
                let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
                    .map_err(|_|HostError::Configuration)?;
                let consent=source.current_cpu_time(&i.agent).ok_or(HostError::Configuration)?;
                if consent.identity!=identity||source.stop_directory()!=generation.as_path()||!signals.clear(){return Ok(WakeResult::Idle);}
                let mut cursor=self._guard.open_event_cursor(event_tag(&i.slot_tag,&identity))
                    .ok_or(HostError::InitialLedgerUnverified)?;
                let fence=crate::windows_https::RequestFence::new(&signals,remaining(clock(),expiry))
                    .map_err(|_|HostError::StatusUnverified)?;
                if cursor.pending().is_some()&&!windows_browser::recover_pending_event(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,
                    &self._guard,&identity,&mut cursor,&mut source,clock,&fence,||remaining(clock(),expiry)>0&&signals.clear()&&stop_clear())
                    .map_err(|_|HostError::StatusUnverified)?{
                    return Ok(WakeResult::ReconcileRequired);
                }
                let Some(after)=cursor.confirmed()else{return Ok(WakeResult::ReconcileRequired);};
                let evidence=crate::windows_trial_evidence::load_running_trial(evidence_dir,clock()).ok_or(HostError::Configuration)?;
                let worker:String=i.worker_release_sha256.iter().map(|b|format!("{b:02x}")).collect();
                if evidence.worker_sha256!=worker||self.power_recovery.check(power_policy,aegis_node_core::windows_power::observe()).is_err(){
                    return Ok(WakeResult::ReconcileRequired);
                }
                let at=clock();
                let deadline=at.saturating_add(remaining(at,expiry));
                if deadline<=at{return Ok(WakeResult::Idle);}
                windows_browser::open_hint_stream(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,
                    &identity,after,&evidence,&mut source,clock,&signals,deadline,
                    ||remaining(clock(),expiry)>0&&signals.clear()&&stop_clear())
                    .map_err(|_|HostError::StatusUnverified)?
            };
            if let Some((stream,head,remote_expiry))=opened{
                expiry=expiry.min(remote_expiry);
                let mut hint=Some(head).filter(|s|*s>0);
                loop{
                    if remaining(clock(),expiry)==0||!signals.clear()||!stop_clear(){return Ok(WakeResult::Idle);}
                    if let Some(seq)=hint.take(){
                        let at=clock();
                        let duration=remaining(at,expiry);
                        let deadline=at.saturating_add(duration);
                        if deadline<=at{return Ok(WakeResult::Idle);}
                        let fence=crate::windows_https::RequestFence::new(&signals,duration)
                            .map_err(|_|HostError::StatusUnverified)?;
                        let mut session_limits=limits;
                        session_limits.consent_expires_at_ms=session_limits.consent_expires_at_ms.min(deadline);
                        match crate::windows_event_turn::drain_hint(Some(seq),8,|head|
                            self.wake_once_in_generation(evidence_dir,Some(head),session_limits,power_policy,clock,
                                Some(&generation),Some(&fence),||remaining(clock(),expiry)>0&&fence.clear()&&stop_clear()))?{
                            WakeResult::AlreadyConfirmed=>{},
                            WakeResult::Confirmed{after,..} if after==seq=>{},
                            WakeResult::Confirmed{after,more:true} if after<seq=>{hint=Some(seq);continue;},
                            _=>return Ok(WakeResult::ReconcileRequired)
                        }
                    }
                    match stream.receive(&signals,remaining(clock(),expiry)).map_err(|_|HostError::StatusUnverified)?{
                        StreamRead::End=>return Ok(WakeResult::Idle),
                        StreamRead::Retry=>break,
                        StreamRead::Hint(next)=>hint=next,
                    }
                }
                // Actual retryable close/error of an established socket is
                // one event. Drop the async handle before a bounded, stopped
                // wait. Repeated server closes cannot renew this permit.
                drop(stream);
                if retry_budget.established_closed(){
                    let left=remaining(clock(),expiry);
                    if !signals.wait_retry_delay(left,Instant::now()+Duration::from_secs(30))
                        .map_err(|_|HostError::StatusUnverified)?{return Ok(WakeResult::Idle);}
                    continue;
                }
            }
            if !signals.clear()||!stop_clear(){return Ok(WakeResult::Idle);}
            let left=remaining(clock(),expiry);
            if left==0||!signals.reconnect(left,Instant::now()+Duration::from_secs(30)).map_err(|_|HostError::StatusUnverified)?{
                return Ok(WakeResult::Idle);
            }
            retry_budget.network_changed();
        }
    }
    /// Explicit owner action to send only the measured trial hashes through
    /// the existing capacity report. The raw reports stay private and are
    /// independently reviewed before the staff approves.
    pub fn report_trial<T>(&mut self,evidence_dir:&std::path::Path,clock:T)->Result<(String,String),HostError>
    where T:Fn()->u64+Copy{
        let evidence=crate::windows_trial_evidence::load_running_trial(evidence_dir,clock())
            .ok_or(HostError::Configuration)?;
        let i=&self.installation;
        let worker:String=i.worker_release_sha256.iter().map(|b|format!("{b:02x}")).collect();
        if evidence.worker_sha256!=worker{return Err(HostError::Configuration);}
        let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
            .map_err(|_|HostError::Configuration)?;
        windows_browser::report_trial(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,&evidence,&mut source,clock)
            .map_err(|_|HostError::StatusUnverified)?;
        let (m,a)=evidence.hashes();Ok((m.to_owned(),a.to_owned()))
    }
    /// Owner-local evidence and fresh authenticated approval diagnostic.
    /// The legacy global gate stays false; this method never activates work.
    pub fn inspect_activation<T>(&mut self,evidence_dir:&std::path::Path,clock:T)->Result<bool,HostError>
    where T:Fn()->u64+Copy{
        let evidence=crate::windows_trial_evidence::load_running_trial(evidence_dir,clock())
            .ok_or(HostError::Configuration)?;
        let i=&self.installation;
        let worker:String=i.worker_release_sha256.iter().map(|b|format!("{b:02x}")).collect();
        if evidence.worker_sha256!=worker{return Ok(false);}
        let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
            .map_err(|_|HostError::Configuration)?;
        windows_browser::inspect_activation(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,&evidence,&mut source,clock)
            .map_err(|_|HostError::StatusUnverified)
    }
    /// One owner-pinned read-only mission selection. No claim or execution.
    pub fn inspect_selected(&mut self,issue:Option<&str>,mut clock:impl FnMut()->u64,
        status_max_age_ms:u64)->Result<HostInspection,HostError>{
        let i=&self.installation;
        let (r,e,selected)=windows_browser::recover_selected(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,&mut clock,issue).map_err(|_|HostError::StatusUnverified)?;
        let now=clock();
        if verified_status_deadline(&r.binding,&e,status_max_age_ms,now).is_none()||
            now>=r.agent_expires_at_ms{return Err(HostError::StatusUnverified);}
        let worker=inspect_installed_worker(&i.ledger_dir,&i.worker_dir,&i.worker_release_sha256,
            &r.binding.identity.node,now);
        // Read recovery metadata only when the normal open is fenced or a
        // durable candidate awaits reconciliation. No new claim or launch.
        let recovery=if matches!(worker,WorkerInspection::RecoveryRequired|WorkerInspection::CandidatePending){
            self._guard.inspect_original_recovery(&r.binding.identity.node,&i.agent,now)
        }else{None};
        // Local inspection can block. Recheck original status evidence
        // against the current clock before returning even diagnostics.
        let finished=clock();
        if finished<now||verified_status_deadline(&r.binding,&e,status_max_age_ms,finished).is_none()||
            finished>=r.agent_expires_at_ms{return Err(HostError::StatusUnverified);}
        Ok(HostInspection{binding:r.binding,node_status:e,agent_credential_id:r.agent_credential_id,
            agent_expires_at_ms:r.agent_expires_at_ms,worker,selected,recovery})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->WindowsInstallation{
        let r=std::env::temp_dir().join("aegis-host-missing-fixture");
        WindowsInstallation{key_dir:r.join("key"),receipt_dir:r.join("receipt"),ledger_dir:r.join("ledger"),
            worker_dir:r.join("worker"),slot_tag:[1;32],worker_release_sha256:[2;32],
            owner:"own_1111111111111111".into(),agent:"agt_2222222222222222".into(),label:"Windows test".into()}
    }
    #[test]fn invalid_installation_has_no_side_effects(){
        let mut i=fixture();i.ledger_dir=i.receipt_dir.clone();
        assert!(matches!(WindowsHost::open_installation(i),Err(HostError::Configuration)));
        let mut i=fixture();i.worker_dir=i.key_dir.join("child");
        assert!(matches!(WindowsHost::open_installation(i),Err(HostError::Configuration)));
        let mut i=fixture();i.slot_tag=[0;32];
        assert!(matches!(WindowsHost::open_installation(i),Err(HostError::Configuration)));
    }
    #[test]fn missing_installation_denies_before_any_remote_call(){
        assert!(matches!(WindowsHost::open_installation(fixture()),Err(HostError::Configuration)));
    }
}
