//! Windows host composition for the previously tested device transaction.
//! Internal and inactive until trusted identity selection, vetted signing,
//! HTTPS dispatch, installer and independent acceptance are all available.
//! Browser invocation is not proof of login or authorization.
use crate::{node_pop::{self,DeviceCrypto},node_enrollment,node_qualification,
    personal_enrollment::{EnrollError,PersonalEnrollmentVault},
    windows_loopback::{self,Listener},
    windows_pairing::{self,Pending,PairingReceipt}};
use std::time::{Duration,Instant};
use crate::windows_cancel::PairCancellation;

use crate::windows_origin::origin_pin;
struct Secret(String);
impl Drop for Secret{fn drop(&mut self){unsafe{for b in self.0.as_bytes_mut(){std::ptr::write_volatile(b,0);}}}}
fn b64url(b:&[u8])->String{
    node_pop::base64(b).replace('+',"-").replace('/',"_").trim_end_matches('=').to_owned()
}
// No authority is inferred from a browser callback. Re-pair: the trusted
// installation names owner/agent and the reply must match them. First
// pairing (3209 shared pairing design 3.2): owner and agent are both empty,
// the owner picks the agent on the Hub consent page, and the choice is taken
// only from the authenticated token reply (windows_pairing::consented).
// Every recovery path still needs a named selection and fails closed on "".
pub(crate) struct Selection<'a>{pub owner:&'a str,pub agent:&'a str,pub label:&'a str}
impl<'a> Selection<'a>{
    /// None = choose on the consent page; Some = both ids valid; Err = anything else.
    fn chosen(&self)->Result<Option<(&'a str,&'a str)>,EnrollError>{
        match (self.owner.is_empty(),self.agent.is_empty()){
            (true,true)=>Ok(None),
            (false,false) if node_enrollment::id(self.owner,"own_")&&node_enrollment::id(self.agent,"agt_")=>Ok(Some((self.owner,self.agent))),
            _=>Err(EnrollError::Invalid),
        }
    }
}
#[cfg(test)]
pub(crate) fn pair<V,C,R,B,T,F>(selection:Selection<'_>,vault:&mut V,crypto:&mut C,
    random:R,open_browser:B,clock:T,dispatch:F)->Result<PairingReceipt,EnrollError>
where V:PersonalEnrollmentVault,C:DeviceCrypto,R:FnMut(&mut [u8])->Result<(),()>,
    B:FnOnce(&str)->Result<(),()>,T:FnMut()->u64,
    F:FnOnce(&str,&[(&str,&str)])->Result<Vec<u8>,()>{
    pair_with_return(selection,vault,crypto,random,open_browser,clock,dispatch,||{},&PairCancellation::new())
}
fn pair_with_return<V,C,R,B,T,F,H>(selection:Selection<'_>,vault:&mut V,crypto:&mut C,
    mut random:R,open_browser:B,mut clock:T,dispatch:F,on_return:H,cancel:&PairCancellation)->Result<PairingReceipt,EnrollError>
where V:PersonalEnrollmentVault,C:DeviceCrypto,R:FnMut(&mut [u8])->Result<(),()>,
    B:FnOnce(&str)->Result<(),()>,T:FnMut()->u64,
    F:FnOnce(&str,&[(&str,&str)])->Result<Vec<u8>,()>,H:FnOnce(){
    let chosen=selection.chosen()?;
    if cancel.cancelled(){return Err(EnrollError::Invalid);}
    let mut state=[0u8;32];let mut verifier=[0u8;32];
    random(&mut state).map_err(|_|EnrollError::Invalid)?;
    random(&mut verifier).map_err(|_|EnrollError::Invalid)?;
    if state==[0;32]||verifier==[0;32]||state==verifier{return Err(EnrollError::Invalid);}
    let state=Secret(b64url(&state));let verifier_text=Secret(b64url(&verifier));
    for b in &mut verifier{unsafe{std::ptr::write_volatile(b,0);}}
    let listener=Listener::bind().map_err(|_|EnrollError::Invalid)?;
    let public=node_pop::base64(&crypto.public_key().map_err(|_|EnrollError::Invalid)?);
    let started=clock();
    if started==0{return Err(EnrollError::Invalid);}
    let p=Pending{origin:origin_pin(),port:listener.port(),state:&state.0,verifier:&verifier_text.0,
        public_key_b64:&public,created_at_ms:started,owner:chosen.map(|c|c.0),agent:chosen.map(|c|c.1)};
    let url=Secret(windows_loopback::authorize_url(&p,selection.label,crypto).map_err(|_|EnrollError::Invalid)?);
    let end=Instant::now()+Duration::from_secs(600);
    if cancel.cancelled(){return Err(EnrollError::Invalid);}
    open_browser(&url.0).map_err(|_|EnrollError::Invalid)?;
    let returned=listener.wait_cancel(&p,end.saturating_duration_since(Instant::now()),cancel);
    // Valid consent return (including explicit denial) only. No focus
    // change on invalid, unsolicited or expired callbacks.
    if returned.is_ok()||returned.as_ref().err().is_some_and(|e|e.kind()==std::io::ErrorKind::PermissionDenied){
        on_return();
    }
    let returned=returned.map_err(|_|EnrollError::Invalid)?;
    // Cancellation cannot win once the worker owns the exchange boundary.
    // The existing durable intent and publish path must then finish even
    // if the owner closes the UI. No silent retry.
    if !cancel.begin_exchange(){return Err(EnrollError::Invalid);}
    windows_pairing::exchange(vault,&p,&returned.borrowed(),crypto,&mut clock,dispatch)
}

#[cfg(windows)]
mod native{
    use super::*;
    use std::{ffi::c_void,ptr,path::Path};
    use aegis_node_core::device::windows_key::DeviceKeyVault;
    use crate::native_device_crypto::{NativeKeyOps,NativeDeviceCrypto};

    // Only the owner-installed DPAPI slot may supply the signing identity.
    // No new key creation, seed export, fallback provider or retry on error.
    struct WinKeys(DeviceKeyVault);
    impl WinKeys{
        fn reopen(dir:&Path,slot_tag:&[u8;32])->Result<Self,EnrollError>{
            if slot_tag==&[0;32]{return Err(EnrollError::Invalid);}
            DeviceKeyVault::reopen(dir,slot_tag).map(Self).map_err(|_|EnrollError::Uncertain)
        }
    }
    impl NativeKeyOps for WinKeys{
        fn platform(&self)->node_enrollment::Platform{node_enrollment::Platform::Windows}
        fn public_key(&mut self)->Result<Vec<u8>,()>{
            self.0.public_key().map(|k|k.to_vec()).map_err(|_|())
        }
        fn sha256(&mut self,bytes:&[u8])->Result<Vec<u8>,()>{
            Ok(DeviceKeyVault::sha256(bytes).to_vec())
        }
        fn sign_ed25519(&mut self,message:&[u8])->Result<Vec<u8>,()>{
            self.0.sign_ed25519(message).map(|s|s.to_vec()).map_err(|_|())
        }
    }
    fn bind_existing(dir:&Path,slot_tag:&[u8;32])->Result<NativeDeviceCrypto<WinKeys>,EnrollError>{
        let keys=WinKeys::reopen(dir,slot_tag)?;
        NativeDeviceCrypto::bind(keys,node_enrollment::Platform::Windows)
            .map_err(|_|EnrollError::Uncertain)
    }
    #[link(name="bcrypt")]
    extern "system"{fn BCryptGenRandom(algorithm:*mut c_void,buffer:*mut u8,length:u32,flags:u32)->i32;}
    #[link(name="shell32")]
    extern "system"{fn ShellExecuteW(window:*mut c_void,operation:*const u16,file:*const u16,
        parameters:*const u16,directory:*const u16,show:i32)->*mut c_void;}
    #[repr(C)]
    struct FlashInfo{size:u32,window:*mut c_void,flags:u32,count:u32,timeout:u32}
    #[link(name="user32")]
    extern "system"{
        fn IsWindow(window:*mut c_void)->i32;
        fn GetWindowThreadProcessId(window:*mut c_void,pid:*mut u32)->u32;
        fn IsIconic(window:*mut c_void)->i32;
        fn ShowWindowAsync(window:*mut c_void,command:i32)->i32;
        fn SetForegroundWindow(window:*mut c_void)->i32;
        fn FlashWindowEx(info:*mut FlashInfo)->i32;
        fn GetAncestor(window:*mut c_void,flags:u32)->*mut c_void;
    }
    // Only the owner host's own top-level window, never a remote HWND,
    // browser process, focus-stealing injection or synthetic input.
    fn own_window(window:*mut c_void)->bool{
        if window.is_null(){return false;}
        let mut pid=0;
        unsafe{IsWindow(window)!=0&&GetWindowThreadProcessId(window,&mut pid)!=0&&
            pid==std::process::id()&&GetAncestor(window,2)==window}
    }
    fn return_to_window(window:*mut c_void){
        if !own_window(window){return;}
        unsafe{
            if IsIconic(window)!=0{ShowWindowAsync(window,9);}
            // Windows may lawfully deny foreground activation; notify
            // on the taskbar instead. Never bypass foreground policy.
            if SetForegroundWindow(window)==0{
                let mut info=FlashInfo{size:std::mem::size_of::<FlashInfo>() as u32,
                    window,flags:3,count:3,timeout:0};
                FlashWindowEx(&mut info);
            }
        }
    }
    fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
    fn random(out:&mut [u8])->Result<(),()>{
        if out.len()!=32{return Err(());}
        if unsafe{BCryptGenRandom(ptr::null_mut(),out.as_mut_ptr(),32,2)}!=0{return Err(());}
        Ok(())
    }
    // Only the exact staging authorize URL generated above; no command,
    // arbitrary shell input, external tool or browser credentials.
    fn open_browser(url:&str)->Result<(),()>{
        if !url.starts_with(&format!("{}/oauth/authorize?",origin_pin()))||
            url.len()>4096||url.chars().any(char::is_control){return Err(());}
        let verb=wide("open");let mut target=wide(url);
        let result=unsafe{ShellExecuteW(ptr::null_mut(),verb.as_ptr(),target.as_ptr(),
            ptr::null(),ptr::null(),1)} as usize;
        for b in &mut target{unsafe{std::ptr::write_volatile(b,0);}}
        if result<=32{return Err(());}Ok(())
    }
    // In-process trusted composition only. Not a command-line entry point.
    // Selection, distinct installer-owned directories and slot tag must
    // originate in owner setup. A missing/locked/ambiguous key denies
    // before the browser is opened. No auto-provision on pairing.
    // Windows UI cancellation/foreground restoration remain host gates.
    pub(crate) fn pair_native<T>(selection:Selection<'_>,receipt_dir:&Path,
        key_dir:&Path,slot_tag:&[u8;32],window:*mut c_void,clock:T,cancel:&PairCancellation)->Result<PairingReceipt,EnrollError>
    where T:FnMut()->u64{
        if cancel.cancelled()||receipt_dir==key_dir||!own_window(window){return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let mut vault=windows_pairing::NativeVault::new(receipt_dir);
        pair_with_return(selection,&mut vault,&mut crypto,random,open_browser,clock,
            crate::windows_https::dispatch,||return_to_window(window),cancel)
    }

    // Same exact protected slot and fixed origin as fresh pairing.
    // The real WinHTTP node status path is fixed here; no arbitrary
    // caller-supplied dispatcher, retry, repair or work grant.
    pub(crate) fn recover_native<T>(selection:Selection<'_>,receipt_dir:&Path,
        key_dir:&Path,slot_tag:&[u8;32],clock:T)
        ->Result<(PairingReceipt,node_enrollment::StatusEvidence),EnrollError>
    where T:FnMut()->u64{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        windows_pairing::recover_native_status(receipt_dir,origin_pin(),selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status)
    }
    pub(crate) fn recover_selected<T>(selection:Selection<'_>,receipt_dir:&Path,
        key_dir:&Path,slot_tag:&[u8;32],clock:T,issue:Option<&str>)
        ->Result<(PairingReceipt,node_enrollment::StatusEvidence,Option<crate::exact_cpu_contract::ExactCpuSelection>),EnrollError>
    where T:FnMut()->u64{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        windows_pairing::recover_native_selection(receipt_dir,origin_pin(),selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,issue)
    }

    // Borrowed sealed credential never leaves the original vault callback.
    // Each wire object permits one original claim and one original submit.
    struct FixedWire<'a,T>{
        bearer:&'a str,handle:&'a str,selected:crate::exact_cpu_contract::ExactCpuSelection,
        lease:Option<crate::claim_receipt::ClaimedLease>,claim_sent:bool,return_sent:bool,clock:T,
        permission:Option<&'a node_qualification::JobPermission>,
        stored:&'a node_qualification::Stored,
        identity:&'a crate::device_authority::DeviceIdentity,deadline:u64,
        node_bearer:&'a str,crypto:&'a mut NativeDeviceCrypto<WinKeys>,
        enrolled:&'a node_enrollment::EnrollmentBinding,status:&'a node_enrollment::StatusEvidence,
        fence:&'a crate::windows_https::RequestFence<'a>,
    }
    impl<T:Fn()->u64> aegis_node_core::device::windows_runtime::FirstFixedTurnWire for FixedWire<'_,T>{
        fn activation_matches(&self,id:&aegis_node_core::device::windows_runtime::FixedTurnIdentity<'_>,
            limits:&aegis_node_core::device::windows_runtime::FixedTurnLimits,_worker:&[u8;32],now:u64)->bool{
            // Every claim passes this gate: this computer and the Hub clear the
            // exact build now, and the unit is at least the measured minimum.
            let r=self.stored.record();
            let Ok(cleared)=node_qualification::cleared_for(Some(self.stored),self.permission,self.status.checked_at_ms,now,
                self.selected.required_cpu_us)else{return false;};
            cleared.build_manifest_sha256()==r.build_manifest_sha256.as_str()&&
                id.node==self.identity.node&&self.identity.agent.as_deref()==Some(id.agent)&&
                id.origin==self.identity.origin&&id.handle==self.handle&&id.epoch==self.identity.key_generation&&
                id.authority_deadline==self.deadline&&now<self.deadline&&now>=r.newest_measured_at_ms&&
                limits.processors==r.processors&&u64::from(limits.rate_basis_points)==r.rate_basis_points&&
                limits.observe_stop_us==r.observe_stop_us&&limits.burst_accounting_us==r.burst_accounting_us&&
                limits.measured_at_ms==r.oldest_measured_at_ms&&now<limits.qualification_expires_at_ms
        }
        fn claim_once(&mut self,hold:&aegis_node_core::device::ClaimHold)->Result<(),aegis_node_core::device::windows_runtime::ClaimFailure>{
            use aegis_node_core::device::windows_runtime::ClaimFailure;
            if self.claim_sent||hold.mission!=self.selected.issue_id||
                hold.policy_revision!=self.selected.policy_revision||
                hold.required.compute_units!=self.selected.required_cpu_us{return Err(ClaimFailure::Unknown);}
            // The claim reaches the Hub only through the shared gate: fresh Hub
            // permission for this build, a valid local record and a unit at
            // least the measured minimum. Nothing else sets claim_sent.
            let (stored,permission,asked_at)=(self.stored,self.permission,self.status.checked_at_ms);
            let now=(self.clock)();
            let mut failed=ClaimFailure::Unknown;
            match node_qualification::claim_when_cleared(Some(stored),permission,asked_at,now,
                hold.required.compute_units,||{
                    self.claim_sent=true;
                    match crate::windows_https::dispatch_first_claim_controlled(origin_pin(),self.bearer,hold,self.fence){
                        Ok(lease)=>{self.lease=Some(lease);true}
                        Err(e)=>{failed=e;false},
                    }
                }){
                Ok(true)=>Ok(()),
                Ok(false)=>Err(failed),
                // The gate never opened: nothing left this computer, and the reason has a name.
                Err(blocked)=>{aegis_node_core::stage::at(blocked.code());Err(ClaimFailure::NotSent)},
            }
        }
        fn current_binding(&mut self)->Result<aegis_node_core::hub_binding::HubBinding,()>{
            let lease=self.lease.as_ref().ok_or(())?;
            let raw=crate::windows_https::dispatch_execution_binding_controlled(origin_pin(),self.bearer,&self.selected.issue_id,self.fence)?;
            crate::exact_cpu_contract::parse_windows_execution_binding(&raw,&self.selected,lease,(self.clock)(),20_000)
        }
        fn report_running(&mut self,a:&aegis_node_core::Attempt)->Result<(),()>{
            if a.scope.node!=self.identity.node||self.lease.as_ref().is_none_or(|l|l.lease_id!=a.scope.lease){return Err(());}
            crate::windows_https::dispatch_running_controlled(origin_pin(),self.node_bearer,&self.identity.node,
                self.identity.key_generation,a,self.stored.record().build_manifest_sha256.as_str(),self.fence)
        }
        fn sign_result(&mut self,evidence:&aegis_node_core::device::execution_proof::CpuUsageEvidence,
            binding:&aegis_node_core::hub_binding::HubBinding,grant:&aegis_node_core::admission::AdmissionGrant,
            return_key:&str,now:u64)->Result<aegis_node_core::device::execution_proof::NodeExecutionProof,()>{
            use aegis_node_core::device::execution_proof::{CpuUsageClaim,NodeExecutionProof};
            let p=node_pop::execution_result_with_usage_at(self.crypto,self.enrolled,self.status,binding,evidence,grant,
                return_key,&[],now,binding.checked_at_ms,20_000).map_err(|_|())?;
            let a=&evidence.candidate().attempt;
            Ok(NodeExecutionProof{node_id:p.node_id,key_generation:p.key_generation,issued_at_ms:p.issued_at_ms,
                signature_b64:p.signature_b64,cpu_usage:Some(CpuUsageClaim{attempt_id:a.id,
                    reserved_cpu_us:a.reservation.compute_units,used_cpu_us:evidence.used_cpu_us()})})
        }
        fn submit_once_and_verify(&mut self,c:&aegis_node_core::Candidate,raw:&[u8],intent:&[u8])->Result<bool,()>{
            if self.return_sent||self.lease.as_ref().is_none_or(|l|l.lease_id!=c.attempt.scope.lease){return Err(());}
            let original=crate::return_receipt::fixed_return_payload(raw,intent,c,origin_pin(),self.handle,DeviceKeyVault::sha256)?;
            self.return_sent=true;
            aegis_node_core::stage::at("submit.answer");
            crate::windows_https::dispatch_first_return_controlled(origin_pin(),self.bearer,self.handle,c,raw,intent,self.fence)?;
            aegis_node_core::stage::at("submit.receipt_read");
            // Require exact historical positive receipt; never retry submit.
            let reply=crate::windows_https::dispatch_return_receipt_controlled(origin_pin(),self.bearer,original.payload,Some(self.fence))?;
            aegis_node_core::stage::at(&format!("submit.receipt_judge {}",crate::return_receipt::shape(&reply)));
            let state=crate::return_receipt::parse_fixed_return(&reply,c,&original.proof)?;
            aegis_node_core::stage::at(if matches!(state,crate::return_receipt::ReturnState::SubmittedForReview){"submit.late"}else{"submit.receipt_unknown"});
            Ok(matches!(state,crate::return_receipt::ReturnState::SubmittedForReview))
        }
    }
    /// Owner-requested capacity report carrying this computer's qualification
    /// health when a record exists. No work grant, capacity estimate, or
    /// permission mutation.
    pub(crate) fn report_qualification<T,S>(
        selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        stored:Option<&node_qualification::Stored>,source:&mut S,clock:T,
    )->Result<(),EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        windows_pairing::recover_native_read_with_node(receipt_dir,origin_pin(),selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,false,|r,status,_approval,node_bearer,_agent,_handle,_crypto|{
                let now=clock();
                let deadline=crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now)
                    .ok_or(EnrollError::Uncertain)?;
                let window=crate::device_authority::agreed(source,clock,&r.binding.identity,selection.agent)
                    .ok_or(EnrollError::Invalid)?;
                let expiry=now.checked_add(60_000).ok_or(EnrollError::Invalid)?
                    .min(status.expires_at_ms).min(window.expires_at_ms);
                if now>=deadline||
                    stored.is_some_and(|s|now<s.record().newest_measured_at_ms){return Err(EnrollError::Uncertain);}
                let health=stored.map(node_qualification::Stored::health);
                aegis_node_core::stage::at("report.send");crate::windows_https::dispatch_qualification(origin_pin(),node_bearer,&r.binding.identity.node,
                    health.as_ref(),now,expiry).map_err(|_|EnrollError::Uncertain)
            }).map(|_|())
    }
    // Both supervised and event-driven turns share this exact implementation.
    // The enclosing sealed status callback supplies all authority; no new
    // status request, alternate worker or exported bearer.
    /// What came of one mission. The first two are said before anything is
    /// claimed or written: the mission is not for this device, or its lease
    /// table or daily allowance has no room for it now.
    enum Turn{NotForThisDevice,NoRoomToday{retry_at_ms:u64},Ran(aegis_node_core::device::windows_runtime::FixedTurnResult)}
    fn execute_approved_turn<T,S>(
        selection:&Selection<'_>,r:&PairingReceipt,status:&node_enrollment::StatusEvidence,
        permission:Option<&node_qualification::JobPermission>,node_bearer:&str,bearer:&str,handle:&str,
        crypto:&mut NativeDeviceCrypto<WinKeys>,
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard,
        issue:&str,claim_key:&str,return_key:&str,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        stored:&node_qualification::Stored,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        power:&mut aegis_node_core::windows_power::PowerRecovery,
        source:&mut S,clock:T,fence:&crate::windows_https::RequestFence<'_>,
        owner:&mut dyn FnMut(u64)->bool,
        mut stop_clear:impl FnMut()->bool,mark:impl FnMut(aegis_node_core::device::windows_runtime::Mark)->bool,
    )->Result<Turn,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        use aegis_node_core::{Budget,device::{ClaimHold,windows_runtime::{FixedTurnResult,FixedTurnIdentity}}};
        use crate::device_authority::{check_consent,verified_status_deadline};
        let now=clock();
        if !stop_clear(){return Ok(Turn::Ran(FixedTurnResult::Disabled));}
        let Some(read_deadline)=verified_status_deadline(&r.binding,status,20_000,now)else{return Ok(Turn::Ran(FixedTurnResult::Disabled));};
        let read_deadline=read_deadline.min(limits.consent_expires_at_ms)
            .min(limits.qualification_expires_at_ms).min(stored.record().expires_at_ms);
        aegis_node_core::stage::at("mission.read");let read_fence=fence.bounded(read_deadline.saturating_sub(now)).map_err(|_|EnrollError::Invalid)?;
        let raw=crate::windows_https::dispatch_exact_issue_fenced(origin_pin(),bearer,issue,&read_fence)
            .map_err(|_|EnrollError::Uncertain)?;
        if !stop_clear(){return Ok(Turn::Ran(FixedTurnResult::Disabled));}
        // Closed, taken, another kind of work, or gone: read and understood, not a failure.
        let Ok(selected)=crate::exact_cpu_contract::parse_exact_cpu_data(&raw,issue)else{return Ok(Turn::NotForThisDevice);};
        match node_qualification::cleared_for(Some(stored),permission,status.checked_at_ms,clock(),selected.required_cpu_us){
            Ok(_)=>{},Err(node_qualification::Blocked::UnitTooSmall)=>return Ok(Turn::NotForThisDevice),
            Err(b)=>{aegis_node_core::stage::at(b.code());return Ok(Turn::Ran(FixedTurnResult::Disabled))},
        }
        let now=clock();
        let deadline=verified_status_deadline(&r.binding,status,20_000,now)
            .ok_or(EnrollError::Uncertain)?;
        let identity=&r.binding.identity;
        if identity.agent.as_deref()!=Some(selection.agent)||identity.owner!=selection.owner{return Err(EnrollError::Invalid);}
        let required=Budget{compute_units:selected.required_cpu_us,ai_tokens:0};
        aegis_node_core::stage::at("mission.consent");let consent=source.current_cpu_time(selection.agent).ok_or(EnrollError::Invalid)?;
        let checked=clock();
        if checked<now||checked>=deadline||!stop_clear(){return Err(EnrollError::Invalid);}
        let window=check_consent(identity,selection.agent,&consent,checked,20_000).ok_or(EnrollError::Invalid)?;
        if !window.allows(required){return Ok(Turn::NotForThisDevice);}
        aegis_node_core::stage::at("mission.allowance");let Some((left,day_end))=installation.with_reconciled_owner_allocation(&identity.node,clock(),|left,end|(left,end))
            else{return Ok(Turn::Ran(FixedTurnResult::ReconcileRequired));};
        if left<required.compute_units{return Ok(Turn::NoRoomToday{retry_at_ms:day_end});}
        let limits=aegis_node_core::device::windows_runtime::FixedTurnLimits{
            owner_cpu_us:limits.owner_cpu_us.min(window.limit.compute_units),
            consent_expires_at_ms:limits.consent_expires_at_ms.min(window.expires_at_ms).min(window.fresh_until_ms),
            processors:stored.record().processors,
            rate_basis_points:u32::try_from(stored.record().rate_basis_points).map_err(|_|EnrollError::Invalid)?,
            observe_stop_us:stored.record().observe_stop_us,burst_accounting_us:stored.record().burst_accounting_us,
            measured_at_ms:stored.record().oldest_measured_at_ms,
            qualification_expires_at_ms:limits.qualification_expires_at_ms.min(window.expires_at_ms)
                .min(stored.record().expires_at_ms),
            ..limits};
        let wire_deadline=deadline.min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms);
        aegis_node_core::stage::at("mission.fence");let wire_fence=fence.bounded(wire_deadline.saturating_sub(clock())).map_err(|_|EnrollError::Invalid)?;
        if !wire_fence.clear()||!stop_clear(){return Ok(Turn::Ran(FixedTurnResult::ReconcileRequired));}
        let hold=ClaimHold{key:claim_key.to_owned(),mission:issue.to_owned(),agent:selection.agent.to_owned(),
            policy_revision:selected.policy_revision,required};
        let mut wire=FixedWire{bearer,handle,selected,lease:None,claim_sent:false,return_sent:false,clock,
            permission,stored,identity,deadline,node_bearer,crypto,enrolled:&r.binding,status,fence:&wire_fence};
        // The owner host owns this latch across successive turns.
        let result=installation.approved_fixed_turn(FixedTurnIdentity{node:&identity.node,agent:selection.agent,
            origin:origin_pin(),handle,epoch:identity.key_generation,authority_deadline:deadline},
            &limits,hold,return_key,&mut wire,clock,||{
                // Each no has a name for support; the last one is kept.
                let no=|why:&str|{aegis_node_core::stage::at(why);false};
                let at=clock();
                if !wire_fence.clear(){return no("safe.request_window");}
                if !stop_clear(){return no("safe.stopped");}
                if at>=deadline{return no("safe.status_too_old");}
                if at>=limits.consent_expires_at_ms{return no("safe.consent_window");}
                let Some(consent)=source.current_cpu_time(selection.agent)else{return no("safe.consent");};
                if power.check(power_policy,aegis_node_core::windows_power::observe()).is_err(){return no("safe.power");}
                // A fresh source stamps its own read time. Compare against
                // the end of the read, never the earlier caller timestamp.
                let finished=clock();
                (finished>=at&&finished<deadline&&finished<limits.consent_expires_at_ms&&
                check_consent(identity,selection.agent,&consent,finished,20_000).is_some_and(|c|c.allows(required))&&
                wire_fence.clear()&&stop_clear())||no("safe.after_the_read")
            },mark,owner);
        Ok(Turn::Ran(result))
    }
    /// How long one look at the Hub may step over old calls: its status counts for 20 seconds (`recover_native_read_with_node`), and
    /// what is not done by then is gone on with under a new one.
    const CATCH_UP_MS:u64=10_000;
    pub(crate) enum Opened{
        /// The line, the head of the messages, the end of the consent.
        Line(crate::windows_https::HintStream,u64,u64),
        /// Old calls are left: at once again.
        More,
        /// The Hub opens no line now.
        NotNow,
    }
    /// Open the socket inside the existing sealed receipt callback and read
    /// the cursor head AFTER upgrade. Only the handle and numeric head escape;
    /// no bearer is returned to the host. Every later turn revalidates authority.
    pub(crate) fn open_hint_stream<T,S>(selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        expected:&crate::device_authority::DeviceIdentity,
        cursor:&mut aegis_node_core::device::windows_runtime::EventCursor,
        stored:&node_qualification::Stored,source:&mut S,clock:T,
        signals:&crate::windows_stream_signal::Signals,session_deadline:u64,
        mut stop_clear:impl FnMut()->bool)->Result<Opened,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        if receipt_dir==key_dir||!stop_clear(){return Err(EnrollError::Invalid);}
        let fence=crate::windows_https::RequestFence::new(signals,session_deadline.saturating_sub(clock()))
            .map_err(|_|EnrollError::Invalid)?;
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,result)=windows_pairing::recover_native_read_with_permission(
            receipt_dir,origin_pin(),selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|crate::windows_https::dispatch_status_fenced(origin,payload,&fence),|r,status,permission,bearer,_|{
                let now=clock();
                let window=crate::device_authority::agreed(source,clock,expected,selection.agent)
                    .ok_or(EnrollError::Invalid)?;
                if &r.binding.identity!=expected||node_qualification::may_run(Some(stored),permission,status.checked_at_ms,now).is_err()||
                    crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_none()||
                    !stop_clear(){return Err(EnrollError::Invalid);}
                let expiry=window.expires_at_ms.min(status.expires_at_ms).min(session_deadline);
                if expiry<=now{return Err(EnrollError::Invalid);}
                let stream=match crate::windows_https::connect_hint_stream(origin_pin(),bearer,signals,expiry.saturating_sub(clock())).map_err(|_|EnrollError::Uncertain)?{
                    crate::windows_https::StreamOpen::Ready(stream)=>stream,
                    crate::windows_https::StreamOpen::Retry=>return Ok(Opened::NotNow),
                    crate::windows_https::StreamOpen::End=>return Err(EnrollError::Invalid),
                };
                if !stop_clear()||clock()>=expiry{return Err(EnrollError::Invalid);}
                let catchup=crate::windows_https::RequestFence::new(signals,expiry.saturating_sub(clock()))
                    .map_err(|_|EnrollError::Invalid)?;
                // Read after the socket is open, so no hint is lost between the
                // two. Twenty at a time; one alone when twenty are too large.
                let mut after=cursor.confirmed().ok_or(EnrollError::Uncertain)?;
                let from=after;let begun=std::time::Instant::now();let over=std::cell::Cell::new(false);
                loop{
                    let page=|n|crate::windows_https::dispatch_events_fenced(origin_pin(),bearer,after,n,&catchup)
                        .and_then(|raw|crate::windows_event_turn::skim(&raw,after,|issue|{
                            if begun.elapsed().as_millis() as u64>=CATCH_UP_MS{over.set(true);return true;}
                            // Half a second between two: an agent may ask 120 questions a minute, and it has other computers.
                            // No answer, or a mission that this computer could do: the turn reads it again and decides.
                            std::thread::sleep(std::time::Duration::from_millis(500));
                            crate::windows_https::dispatch_exact_issue_fenced(origin_pin(),bearer,issue,&catchup)
                                .map_or(true,|raw|crate::exact_cpu_contract::parse_exact_cpu_data(&raw,issue).is_ok())
                        }));
                    let seen=page(20).or_else(|_|page(1)).map_err(|_|EnrollError::Uncertain)?;
                    if !stop_clear()||clock()>=expiry{return Err(EnrollError::Invalid);}
                    if seen.to>after&&!cursor.skip(after,seen.to){return Err(EnrollError::Uncertain);}
                    after=seen.to;
                    // Nothing done in the whole slice: the Hub is slow, and the rule for waits comes first.
                    if over.get(){return Ok(if after>from{Opened::More}else{Opened::NotNow});}
                    if seen.mission||after==seen.head{return Ok(Opened::Line(stream,seen.head,expiry));}
                }
            })?;
        Ok(result)
    }
    /// One read-only status answer for this exact build, judged by the one
    /// shared rule (`may_run`): the Hub's permission and this computer's record.
    /// No stream, no claim, no cursor, no mutation.
    /// Sent, the Hub's own time, received: of the status answer that carries this build's permission.
    type Answered=std::cell::Cell<Option<(u64,u64,u64)>>;
    fn timed(seen:&Answered,clock:impl Fn()->u64,ask:impl FnOnce()->Result<Vec<u8>,()>)->Result<Vec<u8>,()>{
        let sent=clock();let raw=ask()?;let received=clock();
        let hub=serde_json::from_slice::<serde_json::Value>(&raw).ok().and_then(|v|v["job_permission"]["checked_at_ms"].as_u64());
        seen.set(hub.map(|h|(sent,h,received)));Ok(raw)
    }
    /// Err: the clocks are more than two minutes apart. Only after every check of that answer: from here on it is another time.
    fn follow(seen:&Answered)->Result<(),()>{
        match seen.get(){Some((sent,hub,received)) if !aegis_node_core::hub_clock::follow(sent,hub,received)=>Err(()),_=>Ok(())}
    }
    /// One status, asked only for the Hub's time. False: this computer's clock is wrong.
    pub(crate) fn follow_hub<T>(selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],clock:T)->Result<bool,EnrollError>
    where T:Fn()->u64+Copy{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;let seen=Answered::default();
        let read=windows_pairing::recover_native_read_with_permission(receipt_dir,origin_pin(),selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|timed(&seen,clock,||crate::windows_https::dispatch_status(origin,payload)),|_,_,_,_,_|Ok(()));
        if follow(&seen).is_err(){return Ok(false);}
        read?;seen.get().map(|_|true).ok_or(EnrollError::Uncertain)
    }
    pub(crate) fn read_permission<T,S>(selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        stored:Option<&node_qualification::Stored>,source:&mut S,clock:T,fence:&crate::windows_https::RequestFence<'_>)
        ->Result<crate::windows_run::Permission,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        let mut crypto=bind_existing(key_dir,slot_tag)?;let seen=Answered::default();
        let read=windows_pairing::recover_native_read_with_permission(
            receipt_dir,origin_pin(),selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|timed(&seen,clock,||crate::windows_https::dispatch_status_fenced(origin,payload,fence)),
            |r,status,permission,_bearer,_|{
                let now=clock();
                crate::device_authority::agreed(source,clock,&r.binding.identity,selection.agent)
                    .ok_or(EnrollError::Invalid)?;
                if crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_none(){
                    return Err(EnrollError::Uncertain);
                }
                Ok(match node_qualification::may_run(stored,permission,status.checked_at_ms,now){
                    Ok(_)=>crate::windows_run::Permission::Allowed,
                    Err(blocked)=>crate::windows_run::Permission::Blocked(blocked.code()),
                })
            });
        // Windows may have set its clock since the last question; no unit runs now.
        if follow(&seen).is_err(){return Ok(crate::windows_run::Permission::Blocked("clock_wrong"));}
        read.map(|(_,_,answer)|answer)
    }
    fn event_keys(slot_tag:&[u8;32],node:&str,event:u64,issue:&str)->(String,String){
        let mut bytes=b"aegis.windows.event-turn.v1\0".to_vec();
        bytes.extend_from_slice(slot_tag);bytes.extend_from_slice(node.as_bytes());
        bytes.extend_from_slice(&event.to_le_bytes());bytes.extend_from_slice(issue.as_bytes());
        let key:String=DeviceKeyVault::sha256(&bytes).iter().map(|b|format!("{b:02x}")).collect();
        (format!("claim_{key}"),format!("return_{key}"))
    }
    /// Recover an interrupted cursor confirmation, never the original
    /// mutation. The existing settle-return path can first obtain and
    /// publish an authenticated receipt if none exists locally.
    pub(crate) fn recover_pending_event<T,S>(selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard,
        expected:&crate::device_authority::DeviceIdentity,
        cursor:&mut aegis_node_core::device::windows_runtime::EventCursor,
        source:&mut S,clock:T,fence:&crate::windows_https::RequestFence<'_>,
        mut stop_clear:impl FnMut()->bool)->Result<bool,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        use crate::windows_event_turn::{wake_one,EventDisposition,WakeResult};
        use aegis_node_core::device::recovery::EventEnd;
        let Some(seq)=cursor.pending()else{return Ok(cursor.confirmed().is_some());};
        let Some(after)=seq.checked_sub(1)else{return Ok(false);};
        if receipt_dir==key_dir||!stop_clear(){return Ok(false);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,result)=windows_pairing::recover_native_read_with_permission(
            receipt_dir,origin_pin(),selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|crate::windows_https::dispatch_status_fenced(origin,payload,fence),|r,status,_permission,bearer,_|{
                let now=clock();
                if &r.binding.identity!=expected||
                    crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_none()||
                    !stop_clear()||crate::device_authority::agreed(source,clock,expected,selection.agent).is_none(){
                    return Ok(false);
                }
                let raw=crate::windows_https::dispatch_next_event_fenced(origin_pin(),bearer,after,fence).map_err(|_|EnrollError::Uncertain)?;
                let end=std::cell::Cell::new(EventEnd::Open);
                let result=wake_one(after,Some(seq),clock(),|_|Ok(raw),|event,kind,issue|{
                    let Some(issue)=issue.filter(|_|kind=="NEW_MISSION_AVAILABLE"&&event==seq)else{return EventDisposition::ReconcileRequired;};
                    let (claim,key)=event_keys(slot_tag,&expected.node,event,issue);
                    end.set(installation.event_end(&expected.node,selection.agent,expected.key_generation,issue,&claim,&key));
                    match end.get(){
                        EventEnd::Returned|EventEnd::Over=>EventDisposition::Confirmed,
                        EventEnd::Again|EventEnd::Open=>EventDisposition::ReconcileRequired,
                    }
                },|old,new|{
                    let at=clock();
                    let still_authorized=at>=now&&stop_clear()&&
                        crate::device_authority::verified_status_deadline(&r.binding,status,20_000,at).is_some()&&
                        crate::device_authority::agreed(source,clock,expected,selection.agent).is_some();
                    if still_authorized&&cursor.confirm(old,new){Ok(())}else{Err(())}
                });
                if end.get()==EventEnd::Again{return Ok(cursor.abandon());}
                Ok(matches!(result,WakeResult::Confirmed{after,..} if after==seq))
            })?;
        Ok(result)
    }
    /// A hint is not permission. Read one addressed event under the same
    /// verified status/vault callback that will perform the fixed turn.
    /// The cursor lock survives the entire turn; no duplicate claim on crash.
    pub(crate) fn approved_event<T,S>(
        selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard,
        expected:&crate::device_authority::DeviceIdentity,
        cursor:&mut aegis_node_core::device::windows_runtime::EventCursor,hint:Option<u64>,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        stored:&node_qualification::Stored,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        power:&mut aegis_node_core::windows_power::PowerRecovery,
        source:&mut S,clock:T,fence:&crate::windows_https::RequestFence<'_>,
        owner:&mut dyn FnMut(u64)->bool,
        mut stop_clear:impl FnMut()->bool,
    )->Result<crate::windows_event_turn::WakeResult,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        use crate::windows_event_turn::{wake_one,EventDisposition,WakeResult};
        use aegis_node_core::device::windows_runtime::FixedTurnResult;
        // The stored record bounds this turn too, not only the claim gate.
        let limits=aegis_node_core::device::windows_runtime::FixedTurnLimits{
            qualification_expires_at_ms:limits.qualification_expires_at_ms.min(stored.record().expires_at_ms),
            ..limits};
        let Some(after)=cursor.confirmed()else{return Ok(WakeResult::ReconcileRequired);};
        let Some(seq)=hint else{return Ok(WakeResult::Idle);};
        if seq<=after{return Ok(WakeResult::AlreadyConfirmed);}
        if !stop_clear()||receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,result)=windows_pairing::recover_native_read_with_node(
            receipt_dir,origin_pin(),selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|crate::windows_https::dispatch_status_fenced(origin,payload,fence),true,|r,status,permission,node_bearer,bearer,handle,crypto|{
                let now=clock();
                let no=|why:&str|{aegis_node_core::stage::at(why);Ok(WakeResult::ReconcileRequired)};
                if &r.binding.identity!=expected{return no("event.identity");}
                if let Err(b)=node_qualification::may_run(Some(stored),permission,status.checked_at_ms,now){return no(b.code());}
                if crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_none(){return no("event.status_age");}
                if !stop_clear(){return no("event.stopped");}
                if crate::device_authority::agreed(source,clock,expected,selection.agent).is_none(){return no("event.consent");}
                aegis_node_core::stage::at("event.read");let raw=crate::windows_https::dispatch_next_event_fenced(origin_pin(),bearer,after,fence).map_err(|_|EnrollError::Uncertain)?;
                aegis_node_core::stage::at("event.judge");if !stop_clear(){return Ok(WakeResult::ReconcileRequired);}
                // The turn takes `limits` by value; keep the two bounds it
                // checks afterwards.
                let (consent_expires,qualification_expires)=(limits.consent_expires_at_ms,limits.qualification_expires_at_ms);
                let cursor=std::cell::RefCell::new(cursor);
                let confirmation=std::cell::Cell::new(None);
                // How the cursor moves on: Skip = nothing was begun; Over = the
                // child is proven stopped and charged, no result will come.
                #[derive(Clone,Copy,PartialEq)]
                enum End{Returned,Skip,Over}
                let end=std::cell::Cell::new(End::Returned);
                let full=std::cell::Cell::new(None);
                let result=wake_one(after,Some(seq),clock(),|_|Ok(raw),|event,kind,issue|{
                    // This cursor belongs to this device alone: stepping over
                    // a message takes nothing from the agent's own reader.
                    let Some(issue)=issue.filter(|_|kind==crate::windows_event_turn::MISSION)else{
                        end.set(End::Skip);return EventDisposition::Confirmed;};
                    let (claim,returned)=event_keys(slot_tag,&expected.node,event,issue);
                    match execute_approved_turn(&selection,r,status,permission,node_bearer,bearer,handle,crypto,installation,
                        issue,&claim,&returned,limits,stored,power_policy,power,source,clock,fence,owner,&mut stop_clear,
                        |m|{let mut c=cursor.borrow_mut();match m{
                            aegis_node_core::device::windows_runtime::Mark::Begin=>c.begin(event),
                            aegis_node_core::device::windows_runtime::Mark::TakeBack=>c.abandon()}}){
                        Ok(Turn::Ran(FixedTurnResult::SubmittedForReview))=>EventDisposition::Confirmed,
                        // Taken by someone else, or no longer open: the next one, please.
                        Ok(Turn::Ran(FixedTurnResult::Refused))=>{end.set(End::Over);EventDisposition::Confirmed},
                        Ok(Turn::Ran(FixedTurnResult::Interrupted))=>{
                            // For support: why a job that began brought no result.
                            eprintln!("stage {}",aegis_node_core::stage::last());
                            // Its program is gone. The mission goes back at once; if the Hub does
                            // not take it, this computer waits for the end of the lease.
                            let back=installation.stopped_lease(issue,clock()).is_some_and(|l|
                                crate::windows_https::dispatch_give_back(origin_pin(),bearer,issue,&l,!stop_clear()).is_ok()&&
                                installation.lease_given_back(&l,clock()));
                            eprintln!("stage {}",if back{"given_back"}else{"not_given_back"});
                            end.set(End::Over);EventDisposition::Confirmed},
                        Ok(Turn::NotForThisDevice)=>{end.set(End::Skip);EventDisposition::Confirmed},
                        Ok(Turn::NoRoomToday{retry_at_ms})=>{full.set(Some(retry_at_ms));EventDisposition::ReconcileRequired},
                        _=>EventDisposition::ReconcileRequired,
                    }
                },|old,new|{confirmation.set(Some((old,new)));Ok(())});
                if let Some(retry_at_ms)=full.get(){return Ok(WakeResult::AllowanceUsed{retry_at_ms});}
                // Local facts need no running owner session: a Stop during the
                // job must not leave the next Start with an unknown outcome.
                if let (End::Skip|End::Over,Some((old,new)))=(end.get(),confirmation.get()){
                    let mut c=cursor.borrow_mut();
                    let moved=if end.get()==End::Skip{c.skip(old,new)}else{c.confirm(old,new)};
                    return Ok(if moved{result}else{WakeResult::ReconcileRequired});
                }
                // A terminal journal receipt is necessary, not permission
                // to advance after this owner session has ended. Preserve
                // pending for exact receipt reconciliation on a later Start.
                if let Some((old,new))=confirmation.get(){
                    let at=clock();
                    let authorized=at>=now&&at<consent_expires&&
                        at<qualification_expires&&stop_clear()&&
                        crate::device_authority::verified_status_deadline(&r.binding,status,20_000,at).is_some()&&
                        crate::device_authority::agreed(source,clock,expected,selection.agent).is_some();
                    aegis_node_core::stage::at("event.confirm");if !authorized||!cursor.borrow_mut().confirm(old,new){return Ok(WakeResult::ReconcileRequired);}
                }
                Ok(result)
            })?;
        Ok(result)
    }
    pub(crate) fn recover_return<T>(selection:Selection<'_>,receipt_dir:&Path,
        key_dir:&Path,slot_tag:&[u8;32],clock:T,
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard,lease:&str,record:bool)
        ->Result<crate::return_receipt::ReturnState,EnrollError>
    where T:FnMut()->u64{
        if receipt_dir==key_dir||!crate::exact_cpu_contract::safe_id(lease){return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (r,_,(state,proof))=windows_pairing::recover_native_read(receipt_dir,origin_pin(),selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,|r,_status,bearer,handle|{
                let found=installation.with_original_return(&r.binding.identity.node,selection.agent,lease,|c,raw,intent|{
                    let original=crate::return_receipt::fixed_return_payload(raw,intent,c,origin_pin(),handle,
                        DeviceKeyVault::sha256).map_err(|_|EnrollError::Invalid)?;
                    let reply=crate::windows_https::dispatch_return_receipt(origin_pin(),bearer,original.payload)
                        .map_err(|_|EnrollError::Uncertain)?;
                    let state=crate::return_receipt::parse_fixed_return(&reply,c,&original.proof).map_err(|_|EnrollError::Invalid)?;
                    let proof=if matches!(state,crate::return_receipt::ReturnState::SubmittedForReview){
                        Some((c.clone(),DeviceKeyVault::sha256(raw),DeviceKeyVault::sha256(intent)))
                    }else{None};
                    Ok((state,proof))
                }).ok_or(EnrollError::Invalid)?;
                found.unwrap_or(Ok((crate::return_receipt::ReturnState::Unknown,None)))
            })?;
        // Native read has completed its original status/key freshness
        // checks. Only a positive, exact response can publish a local
        // review receipt. Recheck the original files under the ledger lock.
        if record{
            if let Some((candidate,raw_sha,intent_sha))=proof{
                if !installation.record_verified_return(&r.binding.identity.node,selection.agent,
                    &candidate,raw_sha,intent_sha){return Err(EnrollError::Uncertain);}
            }
        }
        Ok(state)
    }

    #[cfg(test)]
    mod protected_binding_tests{
        use super::*;
        fn selection()->Selection<'static>{Selection{owner:"own_1111111111111111",
            agent:"agt_2222222222222222",label:"Windows fixture"}}
        #[test]fn missing_key_or_zero_slot_denies_before_browser_or_dispatch(){
            let root=std::env::temp_dir().join(format!("aegis-missing-pair-slot-{}",std::process::id()));
            let keys=root.join("keys");let receipts=root.join("receipts");
            assert!(!root.exists());
            assert!(bind_existing(&keys,&[0;32]).is_err());
            assert!(bind_existing(&keys,&[1;32]).is_err());
            assert!(recover_native(selection(),&receipts,&keys,&[1;32],||panic!("no clock")).is_err());
            assert!(pair_native(selection(),&receipts,&keys,&[1;32],ptr::null_mut(),||panic!("no clock"),&PairCancellation::new()).is_err());
            assert!(!own_window(ptr::null_mut()));
            assert!(!root.exists());
        }
    }
}

// Internal trusted host entry points; no public remote or CLI signer API.
#[cfg(windows)]
pub(crate) use native::{follow_hub,pair_native,recover_native,recover_selected,recover_return,approved_event,report_qualification,open_hint_stream,Opened,recover_pending_event,read_permission};

#[cfg(test)]
mod tests{
    use super::*;
    struct Crypto;
    impl DeviceCrypto for Crypto{
        fn public_key(&mut self)->Result<[u8;32],()>{Ok([1;32])}
        fn sha256(&mut self,_:&[u8])->Result<[u8;32],()>{Ok([3;32])}
        fn sign_ed25519(&mut self,_:&[u8])->Result<[u8;64],()>{Ok([2;64])}
    }
    struct Vault;
    impl PersonalEnrollmentVault for Vault{
        fn reserve(&mut self,_:&[u8;32])->Result<(),EnrollError>{panic!("no valid callback")}
        fn publish(&mut self,_:&[u8;32],_:&[u8])->Result<(),EnrollError>{panic!("no valid callback")}
    }
    fn selection()->Selection<'static>{Selection{owner:"own_1111111111111111",agent:"agt_2222222222222222",label:"Windows test"}}
    // 3209: a half selection is refused before any random, browser or
    // dispatch; the consent-page mode opens a URL that names no owner/agent.
    #[test]fn half_selection_refused_and_consent_url_names_no_agent(){
        for (o,a) in [("own_1111111111111111",""),("","agt_2222222222222222"),("user_1","agt_2222222222222222")]{
            assert!(pair(Selection{owner:o,agent:a,label:"Windows test"},&mut Vault,&mut Crypto,
                |_|panic!("no rng"),|_|panic!("no browser"),||panic!("no clock"),|_,_|panic!("no dispatch")).is_err());
        }
        let mut n=0u8;let mut seen=String::new();
        let r=pair(Selection{owner:"",agent:"",label:"Windows test"},&mut Vault,&mut Crypto,
            |out|{n+=1;out.fill(n);Ok(())},|url|{seen=url.to_owned();Err(())},||100,|_,_|panic!("no dispatch"));
        assert!(r.is_err());
        assert!(seen.contains("client_id=aegisnode_windows")&&seen.contains("device_label=Windows%20test"),"{seen}");
        assert!(!seen.contains("own_")&&!seen.contains("agt_")&&!seen.contains("agent"),"{seen}");
    }
    #[test]fn rng_failure_or_repeat_denies_before_open(){
        let r=pair(selection(),&mut Vault,&mut Crypto,|_|Err(()),|_|panic!("no browser"),||100,|_,_|panic!("no dispatch"));
        assert!(r.is_err());
        let r=pair(selection(),&mut Vault,&mut Crypto,|out|{out.fill(7);Ok(())},|_|panic!("no browser"),||100,|_,_|panic!("no dispatch"));
        assert!(r.is_err());
    }
    #[test]fn pre_cancel_denies_before_random_browser_or_dispatch(){
        let cancel=PairCancellation::new();assert!(cancel.cancel());
        assert!(pair_with_return(selection(),&mut Vault,&mut Crypto,
            |_|panic!("no rng"),|_|panic!("no browser"),||panic!("no clock"),
            |_,_|panic!("no dispatch"),||panic!("no return"),&cancel).is_err());
    }
    #[test]fn browser_failure_never_reserves_or_dispatches(){
        let mut n=0;
        let r=pair(selection(),&mut Vault,&mut Crypto,|out|{n+=1;out.fill(n);Ok(())},
            |url|{
                assert!(url.starts_with(&format!("{}/oauth/authorize?",origin_pin())));
                assert!(url.contains("client_id=aegisnode_windows"));
                assert!(url.contains("code_challenge_method=S256"));
                assert!(!url.contains("code_verifier"));
                Err(())
            },||100,|_,_|panic!("no dispatch"));
        assert!(r.is_err());
    }
}
