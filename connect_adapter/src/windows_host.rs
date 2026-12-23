//! What the Windows app does with this computer: connect it once, measure it, ask for permission, run jobs, give way,
//! stop. The shell is the only caller; the paths, the slot and the worker's hash come from its own installation.
use crate::{windows_browser::{self,Selection},
    node_enrollment::{EnrollmentBinding,StatusEvidence},
    device_authority::verified_status_deadline,
    windows_run::{Permission,RecordState,UnitEvent}};
use aegis_node_core::hub_clock;
use aegis_node_core::device::windows_runtime::{inspect_installed_worker,WorkerInspection,
    inspect_installation_roots,InstallationGuard,RecoveryInspection};
use std::path::PathBuf;
pub use crate::windows_cancel::PairCancellation;
pub use crate::exact_cpu_contract::ExactCpuSelection;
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
pub enum HostError{Configuration,Cancelled,PairingUnverified,StatusUnverified,InitialLedgerUnverified,InitialDeviceUnverified,
    /// More than two minutes away from the Hub's; the person has to set it right.
    ClockWrong}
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
    power_recovery:aegis_node_core::windows_power::PowerRecovery,
    agent_handle:Option<String>}
impl WindowsHost{
    pub fn open_installation(installation:WindowsInstallation)->Result<Self,HostError>{
        let dirs=[&installation.key_dir,&installation.receipt_dir,&installation.ledger_dir,&installation.worker_dir];
        for (i,p) in dirs.iter().enumerate(){
            if !p.is_absolute()||dirs.iter().skip(i+1).any(|q|p==q||p.starts_with(q)||q.starts_with(p)){
                return Err(HostError::Configuration);
            }
        }
        // owner/agent both empty = first pairing chooses them on the Hub
        // consent page (3209); otherwise both must be valid ids.
        let unselected=installation.owner.is_empty()&&installation.agent.is_empty();
        if installation.slot_tag==[0;32]||installation.worker_release_sha256==[0;32]||
            (!unselected&&(!crate::node_enrollment::id(&installation.owner,"own_")||
            !crate::node_enrollment::id(&installation.agent,"agt_")))||
            installation.label.trim().is_empty()||installation.label.encode_utf16().count()>80||
            installation.label.chars().any(|c|c.is_control()||matches!(c,'<'|'>')){
            return Err(HostError::Configuration);
        }
        // All four roots must already exist. Fail before any OAuth or Hub
        // call on a physical alias, unsafe ACL, reparse or wrong image hash.
        let guard=inspect_installation_roots(&installation.key_dir,&installation.receipt_dir,
            &installation.ledger_dir,&installation.worker_dir,installation.worker_release_sha256)
            .ok_or(HostError::Configuration)?;
        Ok(Self{installation,_guard:guard,fresh_pairing:None,agent_handle:None,
            power_recovery:aegis_node_core::windows_power::PowerRecovery::default()})
    }
    /// The owner/agent this installation is bound to (after a first pairing:
    /// the consent-page choice) and the agent handle from that exchange.
    /// The shell records these; nothing here is typed by a person.
    pub fn paired_selection(&self)->(&str,&str,Option<&str>){
        (&self.installation.owner,&self.installation.agent,self.agent_handle.as_deref())
    }
    /// Before a browser opens: is this computer's clock surely wrong? A Hub that does not answer says nothing about it.
    pub fn clock_surely_wrong()->bool{
        crate::windows_https::hub_date_ms().is_some_and(|date|hub_clock::surely_wrong(date,hub_clock::local_now_ms()))
    }
    /// From here on this process lives in the Hub's time: its ledger, its samples, its signatures. Before the first look
    /// at the ledger, and again whenever nothing runs (`permission`), because Windows may set its clock meanwhile.
    pub fn follow_hub(&self)->Result<(),HostError>{
        let i=&self.installation;
        match windows_browser::follow_hub(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,hub_clock::now_ms){
            Ok(true)=>{},Ok(false)=>return Err(HostError::ClockWrong),Err(_)=>return Err(HostError::StatusUnverified),
        }
        self.past_the_ledger();
        Ok(())
    }
    /// A name of this installation that stays, for the moment of its next look; not a secret and not sent anywhere.
    pub fn name(&self)->String{self.installation.slot_tag.iter().take(8).map(|b|format!("{b:02x}")).collect()}
    fn past_the_ledger(&self){
        if let Some(wait)=self._guard.ledger_last_ms().and_then(hub_clock::until_past){std::thread::sleep(wait);}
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
    fn pair_cancellable(&mut self,window:usize,clock:impl FnMut()->u64,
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
        // First pairing: adopt the consent-page choice named by the
        // authenticated reply; a re-pair must still name the same pair.
        if self.installation.owner.is_empty()&&self.installation.agent.is_empty(){
            self.installation.owner=receipt.owner.clone();self.installation.agent=receipt.agent.clone();
        }else if self.installation.owner!=receipt.owner||self.installation.agent!=receipt.agent{
            return Err(HostError::PairingUnverified);
        }
        self.agent_handle=Some(receipt.agent_handle.clone());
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
        // The first line of the ledger is already in the Hub's time.
        self.follow_hub()?;
        let i=&self.installation;
        let (r,e)=windows_browser::recover_native(self.selection(),&i.receipt_dir,&i.key_dir,
            &i.slot_tag,&mut clock).map_err(|_|HostError::StatusUnverified)?;
        let now=clock();
        if original.identity!=r.binding.identity||original.platform!=r.binding.platform||
            original.credential_id!=r.binding.credential_id||
            original.public_key_b64!=r.binding.public_key_b64||original.expires_at_ms!=r.binding.expires_at_ms||
            verified_status_deadline(&r.binding,&e,20_000,now).is_none(){
            return Err(HostError::InitialLedgerUnverified);
        }
        // The owner's end is a ceiling by this computer's own clock; the Hub's credentials may end a little earlier.
        let Some(end)=crate::windows_connect::first_window_end(allocation.expires_at_ms,r.binding.expires_at_ms,r.agent_expires_at_ms,now)
            else{return Err(HostError::InitialLedgerUnverified);};
        if !self._guard.initialize_fresh_ledger(&r.binding.identity.node,allocation.cpu_us,now,end,allocation.max_leases){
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
    /// The owner agreed to these values as an upper limit, in the shell. The new
    /// generation takes what the ledger, the pairing and the credential still
    /// leave of it, never more than was agreed.
    fn publish_owner_consent(&mut self,reauthorize:bool,mut cpu_us:u64,mut expires_at_ms:u64,clock:impl Fn()->u64)->Result<(),HostError>{
        let before=clock();
        if before==0||cpu_us==0||cpu_us>aegis_node_core::admission::JSON_SAFE_MAX||
            expires_at_ms<=before||expires_at_ms>aegis_node_core::admission::JSON_SAFE_MAX{
            return Err(HostError::Configuration);
        }
        let v=self.inspect_selected(None,&clock,20_000)?;
        let WorkerInspection::InspectedDisabled{remaining_cpu_us,expires_at_ms:window_end}=v.worker
            else{return Err(HostError::InitialLedgerUnverified);};
        cpu_us=cpu_us.min(remaining_cpu_us);
        expires_at_ms=expires_at_ms.min(window_end).min(v.binding.expires_at_ms).min(v.agent_expires_at_ms);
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
    /// One trusted stream hint in the running generation, with the owner
    /// watch for a unit it may run. No timer, no retry on uncertainty, and no
    /// network on a stale hint. The protected consent provides the original
    /// cursor identity before the fresh remote binding is checked inside the
    /// single turn callback.
    fn wake_once_in_generation<T>(&mut self,qualification_dir:&std::path::Path,hint:Option<u64>,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,generation:Option<&std::path::Path>,session_fence:Option<&crate::windows_https::RequestFence<'_>>,
        owner:&mut dyn FnMut(u64)->bool,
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
        aegis_node_core::stage::at("turn.day");
        // The agreement is a daily one: open this UTC day before a unit. One
        // window per day; a used-up day is said and asked again by itself.
        match self.ensure_day_allowance(limits.owner_cpu_us.min(consent.limit.compute_units),
            limits.consent_expires_at_ms.min(consent.expires_at_ms),&consent.identity.node,clock()){
            Some(aegis_node_core::device::day::DayOutcome::Open)=>{},
            Some(aegis_node_core::device::day::DayOutcome::UsedUp{retry_at_ms})=>
                return Ok(WakeResult::AllowanceUsed{retry_at_ms}),
            other=>{aegis_node_core::stage::at(match other{
                Some(aegis_node_core::device::day::DayOutcome::Waiting)=>"turn.day_waiting",
                Some(_)=>"turn.day_refused",None=>"turn.day_ledger"});return Ok(WakeResult::ReconcileRequired);}
        }
        aegis_node_core::stage::at("turn.cursor");let mut cursor=self._guard.open_event_cursor(event_tag(&i.slot_tag,&consent.identity))
            .ok_or(HostError::InitialLedgerUnverified)?;
        let Some(after)=cursor.confirmed()else{return Ok(WakeResult::ReconcileRequired);};
        if hint.is_some_and(|seq|seq<=after){return Ok(WakeResult::AlreadyConfirmed);}
        let loaded=crate::windows_qualification::load(qualification_dir)
            .ok_or(HostError::Configuration)?;
        let stored=loaded.stored();
        if !loaded.names_worker(&i.worker_release_sha256){return Err(HostError::Configuration);}
        if self.power_recovery.check(power_policy,aegis_node_core::windows_power::observe()).is_err(){
            aegis_node_core::stage::at("turn.power");return Ok(WakeResult::ReconcileRequired);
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
            &consent.identity,&mut cursor,hint,limits,stored,power_policy,&mut self.power_recovery,
            &mut source,clock,&fence,owner,||fence.clear()&&stop_clear()).map_err(|_|HostError::StatusUnverified)
    }
    /// One owner-authorized event session with real network notifications.
    /// Every reconnect reopens the original sealed identity and durable
    /// cursor. Unknown mutation/receipt outcomes never enter reconnect.
    /// `unit` is told from the unit path itself when a unit starts and when
    /// the owner's computer takes it back; no second turn path.
    pub fn run_event_stream<T>(&mut self,qualification_dir:&std::path::Path,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        clock:T,mut stop_clear:impl FnMut()->bool,unit:&mut dyn FnMut(UnitEvent))->Result<WakeResult,HostError>
    where T:Fn()->u64+Copy{
        use crate::device_authority::DeviceConsentSource;
        use crate::windows_https::StreamRead;
        use std::time::{Instant,Duration};
        if !stop_clear(){aegis_node_core::stage::at("idle.1");return Ok(WakeResult::Idle);}
        let (signals,generation,identity,mut expiry)={
            let i=&self.installation;
            let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
                .map_err(|_|HostError::Configuration)?;
            let signals=crate::windows_stream_signal::Signals::stop_only(source.stop_directory())
                .map_err(|_|HostError::Configuration)?;
            let consent=source.current_cpu_time(&i.agent).filter(|_|signals.clear())
                .ok_or(HostError::Configuration)?;
            (signals,source.stop_directory().to_owned(),consent.identity,consent.expires_at_ms.min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms))
        };
        /// An idle line is opened anew once an hour: what the Hub allows is asked again, and a line that died without a
        /// word costs an hour at most.
        const LINE_MAX_MS:u64=3_600_000;
        // A turn that did something ends the session: what is true now is asked and said again before the next one.
        let did=std::cell::Cell::new(false);let mut told=|e:UnitEvent|{did.set(true);unit(e);};let unit:&mut dyn FnMut(UnitEvent)=&mut told;
        let mut last_clock=clock();
        let started=Instant::now();
        let original_duration=Duration::from_millis(expiry.saturating_sub(last_clock));
        let mut remaining=|at:u64,expiry:u64|->u64{
            if at<last_clock{return 0;}
            last_clock=at;
            let monotonic=original_duration.saturating_sub(started.elapsed()).as_millis().min(u64::MAX as u128) as u64;
            expiry.saturating_sub(at).min(monotonic)
        };
        {
            if remaining(clock(),expiry)==0||!signals.clear()||!stop_clear(){aegis_node_core::stage::at("idle.2");return Ok(WakeResult::Idle);}
            let opened={
                let i=&self.installation;
                let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
                    .map_err(|_|HostError::Configuration)?;
                let consent=source.current_cpu_time(&i.agent).ok_or(HostError::Configuration)?;
                if consent.identity!=identity||source.stop_directory()!=generation.as_path()||!signals.clear(){aegis_node_core::stage::at("idle.3");return Ok(WakeResult::Idle);}
                let mut cursor=self._guard.open_event_cursor(event_tag(&i.slot_tag,&identity))
                    .ok_or(HostError::InitialLedgerUnverified)?;
                let fence=crate::windows_https::RequestFence::new(&signals,remaining(clock(),expiry))
                    .map_err(|_|HostError::StatusUnverified)?;
                aegis_node_core::stage::at("stream.pending_event");if cursor.pending().is_some()&&!windows_browser::recover_pending_event(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,
                    &self._guard,&identity,&mut cursor,&mut source,clock,&fence,||remaining(clock(),expiry)>0&&signals.clear()&&stop_clear())
                    .map_err(|_|HostError::StatusUnverified)?{
                    return Ok(WakeResult::ReconcileRequired);
                }
                if cursor.confirmed().is_none(){return Ok(WakeResult::ReconcileRequired);}
                let loaded=crate::windows_qualification::load(qualification_dir).ok_or(HostError::Configuration)?;
                let stored=loaded.stored();
                if !loaded.names_worker(&i.worker_release_sha256){return Err(HostError::Configuration);}
                if self.power_recovery.check(power_policy,aegis_node_core::windows_power::observe()).is_err(){
                    return Ok(WakeResult::ReconcileRequired);
                }
                let at=clock();
                let deadline=at.saturating_add(remaining(at,expiry));
                if deadline<=at{aegis_node_core::stage::at("idle.4");return Ok(WakeResult::Idle);}
                aegis_node_core::stage::at("stream.open");windows_browser::open_hint_stream(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,
                    &identity,&mut cursor,stored,&mut source,clock,&signals,deadline,
                    ||remaining(clock(),expiry)>0&&signals.clear()&&stop_clear())
                    .map_err(|_|HostError::StatusUnverified)?
            };
            if let Some((stream,head,remote_expiry))=opened{
                expiry=expiry.min(remote_expiry);
                let mut hint=Some(head).filter(|s|*s>0);
                loop{
                    if remaining(clock(),expiry)==0||!signals.clear()||!stop_clear(){aegis_node_core::stage::at("idle.5");return Ok(WakeResult::Idle);}
                    if let Some(seq)=hint.take(){
                        let at=clock();
                        let duration=remaining(at,expiry);
                        let deadline=at.saturating_add(duration);
                        if deadline<=at{aegis_node_core::stage::at("idle.6");return Ok(WakeResult::Idle);}
                        let fence=crate::windows_https::RequestFence::new(&signals,duration)
                            .map_err(|_|HostError::StatusUnverified)?;
                        let mut session_limits=limits;
                        session_limits.consent_expires_at_ms=session_limits.consent_expires_at_ms.min(deadline);
                        let mut gave_way=false;
                        let drained=crate::windows_event_turn::drain_hint(Some(seq),8,|head|{
                            let flag=std::cell::Cell::new(false);
                            // The owner watch lives only while this unit may
                            // run; the job's own CPU time is its input.
                            let answer={
                                let mut owner=owner_watch(&flag,&mut *unit);
                                self.wake_once_in_generation(qualification_dir,Some(head),session_limits,power_policy,clock,
                                    Some(&generation),Some(&fence),&mut owner,
                                    ||remaining(clock(),expiry)>0&&fence.clear()&&stop_clear())
                            };
                            gave_way|=flag.get();
                            answer
                        });
                        if gave_way{unit(UnitEvent::GaveWay);}
                        match drained?{ // the stage is the last step of the turn
                            WakeResult::AlreadyConfirmed=>{},
                            WakeResult::Confirmed{after,..} if after==seq=>{},
                            WakeResult::Confirmed{after,more:true} if after<seq=>if !did.get(){hint=Some(seq);continue;},
                            WakeResult::AllowanceUsed{retry_at_ms}=>return Ok(WakeResult::AllowanceUsed{retry_at_ms}),
                            _=>return Ok(WakeResult::ReconcileRequired)
                        }
                    }
                    if did.get(){aegis_node_core::stage::at("turn.done");return Ok(WakeResult::Idle);}
                    let line=LINE_MAX_MS.saturating_sub(started.elapsed().as_millis().min(u64::MAX as u128) as u64);
                    match stream.receive(&signals,remaining(clock(),expiry).min(line),&mut stop_clear).map_err(|_|HostError::StatusUnverified)?{
                        StreamRead::End=>return Ok(WakeResult::Idle),//by its own stage
                        // The next session is opened by the one rule for waits (windows_run.rs), never by a second one here.
                        StreamRead::Retry=>return Ok(WakeResult::Idle),
                        StreamRead::Hint(next)=>hint=next,
                    }
                }
            }
            aegis_node_core::stage::at("stream.not_opened");Ok(WakeResult::Idle)
        }
    }
    /// Explicit owner action to send this computer's qualification health, when
    /// a stored record exists, through the existing capacity report. The raw
    /// reports stay private. No work grant or permission mutation.
    pub fn report_qualification<T>(&mut self,qualification_dir:&std::path::Path,clock:T)->Result<(),HostError>
    where T:Fn()->u64+Copy{
        // A record that exists but does not load is an error, never reported as
        // "no qualification": only an absent record makes the object optional.
        let record_exists=std::fs::symlink_metadata(qualification_dir.join("record.json")).is_ok();
        let loaded=if record_exists{
            Some(crate::windows_qualification::load(qualification_dir).ok_or(HostError::Configuration)?)
        }else{None};
        let stored=loaded.as_ref().map(crate::windows_qualification::Loaded::stored);
        let i=&self.installation;
        let mut source=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock)
            .map_err(|_|HostError::Configuration)?;
        windows_browser::report_qualification(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,stored,&mut source,clock)
            .map_err(|_|HostError::StatusUnverified)
    }
    /// The same measurement, telling the shell which run starts now and
    /// stopping between runs when the owner closes the host.
    pub fn measure_qualification_watched(qualification_dir:&std::path::Path,
        progress:&mut dyn FnMut(u8),stop:impl FnMut()->bool)->&'static str{
        crate::windows_qualification::measure(qualification_dir,progress,stop)
    }
    /// The shell asked the owner just now; cpu_us and expires_at_ms are the
    /// upper limit they agreed to. A live generation inside that limit is used
    /// as it is. One that allows more, ended, or was stopped gets its stop mark
    /// and a new generation takes its place. The first Start has none.
    pub fn ensure_owner_consent(&mut self,cpu_us:u64,expires_at_ms:u64,
        clock:impl Fn()->u64+Copy)->Result<(),HostError>{
        use crate::device_authority::DeviceConsentSource;
        let i=&self.installation;
        if let Ok(mut source)=crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock){
            if source.current_cpu_time(&i.agent).is_some_and(|c|
                c.limit.compute_units<=cpu_us&&c.expires_at_ms<=expires_at_ms){return Ok(());}
        }
        let earlier=crate::windows_owner_consent::stop(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent).is_ok();
        self.publish_owner_consent(earlier,cpu_us,expires_at_ms,clock)
    }
    /// The agreement is a daily one: open this UTC day's window before a unit,
    /// one window per day, never more than the agreed CPU and never past its
    /// end. A used-up day comes back with the time it opens again.
    fn ensure_day_allowance(&self,daily:u64,until:u64,node:&str,now:u64)
        ->Option<aegis_node_core::device::day::DayOutcome>{
        self._guard.open_day_allowance(node,&self.installation.agent,now,until,daily)
    }
    /// The last job first: a unit or a claim that a cut left behind, and a
    /// result whose answer never came. Returns when to look again, or None.
    fn settle_last_job(&self,node:&str,clock:impl Fn()->u64+Copy)->Option<u64>{
        use aegis_node_core::device::day::{owed,Owed,Word,AFTER_LEASE_MS};
        const LOOK_AGAIN_MS:u64=60_000;
        let agent=self.installation.agent.clone();
        match self._guard.settle_cut(node,&agent,clock()){
            Ok(None)=>{},
            Ok(Some(until))=>return Some(until),
            Err(())=>{aegis_node_core::stage::at("last_job.ledger");return Some(clock().saturating_add(LOOK_AGAIN_MS));}
        }
        let Some(open)=self._guard.owed_returns(node,&agent)else{
            aegis_node_core::stage::at("last_job.receipts");return Some(clock().saturating_add(LOOK_AGAIN_MS));};
        for (lease,end) in open{
            // Asking also keeps a receipt that the Hub gives.
            let i=&self.installation;
            let word=match windows_browser::recover_return(self.selection(),&i.receipt_dir,&i.key_dir,
                &i.slot_tag,clock,&self._guard,&lease,true){
                Ok(ReturnState::SubmittedForReview)=>Word::Receipt,
                Ok(ReturnState::Unknown)=>Word::NoneKnown,
                Err(_)=>Word::Silence,
            };
            aegis_node_core::stage::at(match word{Word::Receipt=>"last_job.receipt",Word::NoneKnown=>"last_job.none_known",Word::Silence=>"last_job.silence"});
            let now=clock();
            match owed(end,now,word){
                Owed::Settled=>{},
                Owed::Lost if self._guard.close_as_lost(node,&agent,&lease)=>eprintln!("answer lost"),
                Owed::Waits if word==Word::NoneKnown=>return Some(end.saturating_add(AFTER_LEASE_MS)),
                _=>return Some(now.saturating_add(LOOK_AGAIN_MS)),
            }
        }
        None
    }
    /// What the stored qualification says about (re)measuring now: a valid
    /// record is used, and none, an expired one or another build is measured.
    pub fn record_state(&self,qualification_dir:&std::path::Path,now:u64)->RecordState{
        use crate::node_qualification::Verdict;
        match crate::windows_qualification::load(qualification_dir){
            Some(loaded)=>{
                let r=loaded.stored().record();
                if r.result==Verdict::PASS&&now>=r.newest_measured_at_ms&&now<r.expires_at_ms{RecordState::Usable}
                else{RecordState::Remeasure}
            }
            None=>RecordState::Remeasure,
        }
    }
    /// One read-only status check of this exact build: the Hub's permission and
    /// this computer's own record through the one shared rule. No claim. The
    /// day is opened first (or said to be spent), so nothing is claimed before.
    pub fn permission(&mut self,qualification_dir:&std::path::Path,cpu_us:u64,expires_at_ms:u64,
        clock:impl Fn()->u64+Copy)->Permission{
        use crate::device_authority::DeviceConsentSource;
        if self.power_recovery.check(aegis_node_core::windows_power::ContinuousPowerPolicy::default(),
            aegis_node_core::windows_power::observe()).is_err(){return Permission::OnBattery;}
        let i=&self.installation;
        let mut source=match crate::windows_owner_consent::OwnerConsent::open(&i.receipt_dir,&i.slot_tag,&i.owner,&i.agent,clock){
            Ok(s)=>s,Err(_)=>return Permission::ConsentGone};
        let signals=match crate::windows_stream_signal::Signals::stop_only(source.stop_directory()){
            Ok(s)=>s,Err(_)=>return Permission::ConsentGone};
        let Some(consent)=source.current_cpu_time(&i.agent).filter(|_|signals.clear())else{
            return Permission::ConsentGone};
        let stored=crate::windows_qualification::load(qualification_dir);
        // The Hub is asked first: its answer also says what time it is, and the ledger is written in that time only.
        let Ok(fence)=crate::windows_https::RequestFence::new(&signals,consent.expires_at_ms.saturating_sub(clock()))
            else{return Permission::HubUnreachable};
        let answer=match windows_browser::read_permission(self.selection(),&i.receipt_dir,&i.key_dir,&i.slot_tag,
            stored.as_ref().map(crate::windows_qualification::Loaded::stored),&mut source,clock,&fence){
            Ok(p)=>p,
            Err(_)=>return Permission::HubUnreachable,
        };
        if answer==Permission::Blocked("clock_wrong"){return answer;}
        self.past_the_ledger();
        if let Some(retry_at_ms)=self.settle_last_job(&consent.identity.node,clock){
            return Permission::LastJobOpen{retry_at_ms};
        }
        let now=clock();
        // The agreement is daily: one window per day, opened by itself.
        match self.ensure_day_allowance(cpu_us.min(consent.limit.compute_units),
            expires_at_ms.min(consent.expires_at_ms),&consent.identity.node,now){
            Some(aegis_node_core::device::day::DayOutcome::Open)=>{},
            Some(aegis_node_core::device::day::DayOutcome::UsedUp{retry_at_ms})=>
                return Permission::AllowanceUsed{retry_at_ms},
            // An unsettled ledger is left to the stream's own recovery path;
            // a clock that went back cannot proceed without reconciliation.
            Some(aegis_node_core::device::day::DayOutcome::Waiting)|None=>{},
            Some(aegis_node_core::device::day::DayOutcome::Refused)=>
                return Permission::Blocked("recovery_required"),
        }
        answer
    }
    /// After a unit gave way (design 4B.3: "the node then waits until the
    /// computer is idle again"): the same shared OwnerWatch rule with no unit
    /// of our own, so a busy owner is not offered the next unit at once.
    /// False when stopped while waiting.
    pub fn wait_owner_idle(&mut self,mut stop:impl FnMut()->bool)->bool{
        use aegis_node_program_slot::owner::OwnerWatch;
        let mut watch:Option<OwnerWatch>=None;
        let mut looks=0u8;
        loop{
            if stop(){return false;}
            std::thread::sleep(std::time::Duration::from_millis(250));
            if stop(){return false;}
            let at=std::time::Instant::now();
            if watch.is_none(){watch=OwnerWatch::new(processors(),at,busy_us());continue;}
            let Some(w)=watch.as_mut()else{return false;};
            let active=w.active(at,0,busy_us);
            looks=looks.saturating_add(1);
            if looks>=2&&!active{return true;}
        }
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
/// Busy time of all processors together, in microseconds, from GetSystemTimes:
/// kernel time includes idle, so busy = kernel + user - idle (as qualify_cpu).
#[cfg(windows)]
fn busy_us()->Option<u64>{
    #[repr(C)]
    #[derive(Default,Clone,Copy)]
    struct FileTime{low:u32,high:u32}
    impl FileTime{fn ticks(self)->u64{(u64::from(self.high)<<32)|u64::from(self.low)}}
    #[link(name="kernel32")]
    extern "system"{fn GetSystemTimes(idle:*mut FileTime,kernel:*mut FileTime,user:*mut FileTime)->i32;}
    let (mut idle,mut kernel,mut user)=(FileTime::default(),FileTime::default(),FileTime::default());
    if unsafe{GetSystemTimes(&mut idle,&mut kernel,&mut user)}==0{return None;}
    Some(kernel.ticks().saturating_add(user.ticks()).saturating_sub(idle.ticks())/10)
}
#[cfg(windows)]
fn processors()->u64{
    #[link(name="kernel32")]
    extern "system"{fn GetActiveProcessorCount(group:u16)->u32;}
    u64::from(unsafe{GetActiveProcessorCount(0)})
}
/// The owner watch of one unit (design 4B.2/4B.3): the shared OwnerWatch rule
/// with this computer's busy time and the job's own accounting. The first call
/// is the baseline at the unit's start; it is also where the shell is told the
/// unit runs.
#[cfg(windows)]
fn owner_watch<'a>(flag:&'a std::cell::Cell<bool>,unit:&'a mut dyn FnMut(UnitEvent))
    ->impl FnMut(u64)->bool+'a{
    use aegis_node_program_slot::owner::OwnerWatch;
    let mut watch:Option<OwnerWatch>=None;
    let mut started=false;
    move |own_us:u64|{
        if !started{started=true;unit(UnitEvent::Working);}
        let at=std::time::Instant::now();
        if watch.is_none(){watch=OwnerWatch::new(processors(),at,busy_us());}
        let Some(w)=watch.as_mut()else{return false;};
        let active=w.active(at,own_us,busy_us);
        if active{flag.set(true);}
        active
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
