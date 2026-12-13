//! Windows host composition for the previously tested device transaction.
//! Internal and inactive until trusted identity selection, vetted signing,
//! HTTPS dispatch, installer and independent acceptance are all available.
//! Browser invocation is not proof of login or authorization.
use crate::{node_pop::{self,DeviceCrypto},node_enrollment,
    personal_enrollment::{EnrollError,PersonalEnrollmentVault},
    windows_loopback::{self,Listener},
    windows_pairing::{self,Pending,PairingReceipt}};
use std::time::{Duration,Instant};
use crate::windows_cancel::PairCancellation;

const ORIGIN:&str="https://ai-agent-world-staging.tradefabric-ops.workers.dev";
struct Secret(String);
impl Drop for Secret{fn drop(&mut self){unsafe{for b in self.0.as_bytes_mut(){std::ptr::write_volatile(b,0);}}}}
fn b64url(b:&[u8])->String{
    node_pop::base64(b).replace('+',"-").replace('/',"_").trim_end_matches('=').to_owned()
}
// No authority is inferred from a browser callback. The trusted host must
// already know the selected owner/agent; first-time selection from the
// browser alone is intentionally blocked until that contract is resolved.
pub(crate) struct Selection<'a>{pub owner:&'a str,pub agent:&'a str,pub label:&'a str}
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
    if cancel.cancelled()||!node_enrollment::id(selection.owner,"own_")||!node_enrollment::id(selection.agent,"agt_"){
        return Err(EnrollError::Invalid);
    }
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
    let p=Pending{origin:ORIGIN,port:listener.port(),state:&state.0,verifier:&verifier_text.0,
        public_key_b64:&public,created_at_ms:started,owner:selection.owner,agent:selection.agent};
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
        if !url.starts_with(&format!("{ORIGIN}/oauth/authorize?"))||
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
        windows_pairing::recover_native_status(receipt_dir,ORIGIN,selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status)
    }
    pub(crate) fn recover_selected<T>(selection:Selection<'_>,receipt_dir:&Path,
        key_dir:&Path,slot_tag:&[u8;32],clock:T,issue:Option<&str>)
        ->Result<(PairingReceipt,node_enrollment::StatusEvidence,Option<crate::exact_cpu_contract::ExactCpuSelection>),EnrollError>
    where T:FnMut()->u64{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        windows_pairing::recover_native_selection(receipt_dir,ORIGIN,selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,issue)
    }

    pub(crate) fn recover_claim<T>(selection:Selection<'_>,receipt_dir:&Path,
        key_dir:&Path,slot_tag:&[u8;32],clock:T,
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard)
        ->Result<crate::claim_receipt::ClaimReceipt,EnrollError>
    where T:FnMut()->u64{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,receipt)=windows_pairing::recover_native_read(receipt_dir,ORIGIN,selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,|r,_status,bearer,_handle|{
                installation.with_original_claim(&r.binding.identity.node,selection.agent,|hold|{
                    let raw=crate::windows_https::dispatch_claim_receipt(ORIGIN,bearer,hold)
                        .map_err(|_|EnrollError::Uncertain)?;
                    crate::claim_receipt::parse_cpu_claim_data(&raw,hold).map_err(|_|EnrollError::Invalid)
                }).ok_or(EnrollError::Invalid)?
            })?;
        Ok(receipt)
    }

    // Borrowed sealed credential never leaves the original vault callback.
    // Each wire object permits one original claim and one original submit.
    struct FixedWire<'a,T>{
        bearer:&'a str,handle:&'a str,selected:crate::exact_cpu_contract::ExactCpuSelection,
        lease:Option<crate::claim_receipt::ClaimedLease>,claim_sent:bool,return_sent:bool,clock:T,
        activation:&'a node_enrollment::WindowsActivationEvidence,
        evidence:&'a crate::windows_trial_evidence::TrialEvidence,
        identity:&'a crate::device_authority::DeviceIdentity,deadline:u64,
        fence:&'a crate::windows_https::RequestFence<'a>,
    }
    impl<T:Fn()->u64> aegis_node_core::device::windows_runtime::FirstFixedTurnWire for FixedWire<'_,T>{
        fn activation_matches(&self,id:&aegis_node_core::device::windows_runtime::FixedTurnIdentity<'_>,
            limits:&aegis_node_core::device::windows_runtime::FixedTurnLimits,worker:&[u8;32],now:u64)->bool{
            let expected:String=worker.iter().map(|b|format!("{b:02x}")).collect();
            self.evidence.matches_approval(self.activation)&&self.evidence.worker_sha256==expected&&
                id.node==self.identity.node&&self.identity.agent.as_deref()==Some(id.agent)&&
                id.origin==self.identity.origin&&id.handle==self.handle&&id.epoch==self.identity.key_generation&&
                id.authority_deadline==self.deadline&&now<self.deadline&&now>=self.evidence.newest_ms&&
                limits.processors==self.evidence.processors&&limits.rate_basis_points==self.evidence.rate_basis_points&&
                limits.observe_stop_us==self.evidence.observe_stop_us&&limits.burst_accounting_us==self.evidence.burst_accounting_us&&
                limits.measured_at_ms==self.evidence.oldest_ms&&now<limits.qualification_expires_at_ms&&
                self.selected.required_cpu_us>=self.evidence.minimum_reservation_us
        }
        fn claim_once(&mut self,hold:&aegis_node_core::device::ClaimHold)->Result<(),()>{
            if self.claim_sent||hold.mission!=self.selected.issue_id||
                hold.policy_revision!=self.selected.policy_revision||
                hold.required.compute_units!=self.selected.required_cpu_us{return Err(());}
            self.claim_sent=true;
            self.lease=Some(crate::windows_https::dispatch_first_claim_controlled(ORIGIN,self.bearer,hold,self.fence)?);
            Ok(())
        }
        fn current_binding(&mut self)->Result<aegis_node_core::hub_binding::HubBinding,()>{
            let lease=self.lease.as_ref().ok_or(())?;
            let raw=crate::windows_https::dispatch_execution_binding_controlled(ORIGIN,self.bearer,&self.selected.issue_id,self.fence)?;
            crate::exact_cpu_contract::parse_windows_execution_binding(&raw,&self.selected,lease,(self.clock)(),20_000)
        }
        fn submit_once_and_verify(&mut self,c:&aegis_node_core::Candidate,raw:&[u8],intent:&[u8])->Result<bool,()>{
            if self.return_sent||self.lease.as_ref().is_none_or(|l|l.lease_id!=c.attempt.scope.lease){return Err(());}
            let payload=crate::return_receipt::fixed_return_payload(raw,intent,c,ORIGIN,self.handle,DeviceKeyVault::sha256)?;
            self.return_sent=true;
            crate::windows_https::dispatch_first_return_controlled(ORIGIN,self.bearer,self.handle,c,raw,intent,self.fence)?;
            // Require exact historical positive receipt; never retry submit.
            let reply=crate::windows_https::dispatch_return_receipt_controlled(ORIGIN,self.bearer,payload,Some(self.fence))?;
            Ok(matches!(crate::return_receipt::parse_fixed_return(&reply,c)?,crate::return_receipt::ReturnState::SubmittedForReview))
        }
    }
    /// Owner-approved evidence reporting before staff activation. No work
    /// grant, capacity estimate, or activation mutation.
    pub(crate) fn report_trial<T,S>(
        selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        evidence:&crate::windows_trial_evidence::TrialEvidence,source:&mut S,clock:T,
    )->Result<(),EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        windows_pairing::recover_native_read_with_node(receipt_dir,ORIGIN,selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,|r,status,_approval,node_bearer,_agent,_handle|{
                let now=clock();
                let deadline=crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now)
                    .ok_or(EnrollError::Uncertain)?;
                let consent=source.current_cpu_time(selection.agent).ok_or(EnrollError::Invalid)?;
                let window=crate::device_authority::check_consent(&r.binding.identity,selection.agent,&consent,now,20_000)
                    .ok_or(EnrollError::Invalid)?;
                let expiry=now.checked_add(60_000).ok_or(EnrollError::Invalid)?
                    .min(r.binding.expires_at_ms).min(window.expires_at_ms);
                if now>=deadline||now>=r.agent_expires_at_ms||now<evidence.newest_ms{return Err(EnrollError::Uncertain);}
                let (manifest,aggregate)=evidence.hashes();
                crate::windows_https::dispatch_trial_evidence(ORIGIN,node_bearer,&r.binding.identity.node,
                    manifest,aggregate,now,expiry).map_err(|_|EnrollError::Uncertain)
            }).map(|_|())
    }
    /// Exact, read-only activation diagnostic on the existing sealed status
    /// path. No claim or worker launch, even when all evidence matches.
    pub(crate) fn inspect_activation<T,S>(
        selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        evidence:&crate::windows_trial_evidence::TrialEvidence,source:&mut S,clock:T,
    )->Result<bool,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        if receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,matched)=windows_pairing::recover_native_read_with_activation(
            receipt_dir,ORIGIN,selection.owner,selection.agent,&mut crypto,clock,
            crate::windows_https::dispatch_status,|r,status,activation,_bearer,_handle|{
                let now=clock();
                let valid=activation.is_some_and(|a|evidence.matches_approval(a))&&
                    crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_some()&&
                    now<r.agent_expires_at_ms&&source.current_cpu_time(selection.agent).and_then(|c|
                        crate::device_authority::check_consent(&r.binding.identity,selection.agent,&c,now,20_000))
                        .is_some();
                Ok(valid)
            })?;
        Ok(matched)
    }
    // Both supervised and event-driven turns share this exact implementation.
    // The enclosing sealed status callback supplies all authority; no new
    // status request, alternate worker or exported bearer.
    fn execute_approved_turn<T,S>(
        selection:&Selection<'_>,r:&PairingReceipt,status:&node_enrollment::StatusEvidence,
        activation:Option<&node_enrollment::WindowsActivationEvidence>,bearer:&str,handle:&str,
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard,
        issue:&str,claim_key:&str,return_key:&str,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        evidence:&crate::windows_trial_evidence::TrialEvidence,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        power:&mut aegis_node_core::windows_power::PowerRecovery,
        source:&mut S,clock:T,fence:&crate::windows_https::RequestFence<'_>,
        mut stop_clear:impl FnMut()->bool,before_engine:impl FnOnce()->bool,
    )->Result<aegis_node_core::device::windows_runtime::FixedTurnResult,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        use aegis_node_core::{Budget,device::{ClaimHold,windows_runtime::{FixedTurnResult,FixedTurnIdentity}}};
        use crate::device_authority::{check_consent,verified_status_deadline};
        let Some(activation)=activation.filter(|a|evidence.matches_approval(a))else{return Ok(FixedTurnResult::Disabled);};
        let now=clock();
        if !stop_clear(){return Ok(FixedTurnResult::Disabled);}
        let Some(read_deadline)=verified_status_deadline(&r.binding,status,20_000,now)else{return Ok(FixedTurnResult::Disabled);};
        let read_deadline=read_deadline.min(r.agent_expires_at_ms).min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms);
        let read_fence=fence.bounded(read_deadline.saturating_sub(now)).map_err(|_|EnrollError::Invalid)?;
        let raw=crate::windows_https::dispatch_exact_issue_fenced(ORIGIN,bearer,issue,&read_fence)
            .map_err(|_|EnrollError::Uncertain)?;
        if !stop_clear(){return Ok(FixedTurnResult::Disabled);}
        let selected=crate::exact_cpu_contract::parse_exact_cpu_data(&raw,issue).map_err(|_|EnrollError::Invalid)?;
        let now=clock();
        let deadline=verified_status_deadline(&r.binding,status,20_000,now)
            .ok_or(EnrollError::Uncertain)?.min(r.agent_expires_at_ms);
        let identity=&r.binding.identity;
        if identity.agent.as_deref()!=Some(selection.agent)||identity.owner!=selection.owner{return Err(EnrollError::Invalid);}
        let required=Budget{compute_units:selected.required_cpu_us,ai_tokens:0};
        let consent=source.current_cpu_time(selection.agent).ok_or(EnrollError::Invalid)?;
        let checked=clock();
        if checked<now||checked>=deadline||!stop_clear(){return Err(EnrollError::Invalid);}
        let window=check_consent(identity,selection.agent,&consent,checked,20_000).ok_or(EnrollError::Invalid)?;
        if !window.allows(required){return Err(EnrollError::Invalid);}
        let limits=aegis_node_core::device::windows_runtime::FixedTurnLimits{
            owner_cpu_us:limits.owner_cpu_us.min(window.limit.compute_units),
            consent_expires_at_ms:limits.consent_expires_at_ms.min(window.expires_at_ms).min(window.fresh_until_ms),
            processors:evidence.processors,rate_basis_points:evidence.rate_basis_points,
            observe_stop_us:evidence.observe_stop_us,burst_accounting_us:evidence.burst_accounting_us,
            measured_at_ms:evidence.oldest_ms,
            qualification_expires_at_ms:limits.qualification_expires_at_ms.min(window.expires_at_ms),
            ..limits};
        let wire_deadline=deadline.min(limits.consent_expires_at_ms).min(limits.qualification_expires_at_ms);
        let wire_fence=fence.bounded(wire_deadline.saturating_sub(clock())).map_err(|_|EnrollError::Invalid)?;
        if !wire_fence.clear()||!stop_clear()||!before_engine(){return Ok(FixedTurnResult::ReconcileRequired);}
        let hold=ClaimHold{key:claim_key.to_owned(),mission:issue.to_owned(),agent:selection.agent.to_owned(),
            policy_revision:selected.policy_revision,required};
        let mut wire=FixedWire{bearer,handle,selected,lease:None,claim_sent:false,return_sent:false,clock,
            activation,evidence,identity,deadline,fence:&wire_fence};
        // The owner host owns this latch across successive turns.
        let result=installation.approved_fixed_turn(FixedTurnIdentity{node:&identity.node,agent:selection.agent,
            origin:ORIGIN,handle,epoch:identity.key_generation,authority_deadline:deadline},
            &limits,hold,return_key,&mut wire,clock,||{
                let at=clock();
                if !wire_fence.clear()||!stop_clear()||at>=deadline||at>=limits.consent_expires_at_ms{return false;}
                let Some(consent)=source.current_cpu_time(selection.agent)else{return false;};
                if power.check(power_policy,aegis_node_core::windows_power::observe()).is_err(){return false;}
                // A fresh source stamps its own read time. Compare against
                // the end of the read, never the earlier caller timestamp.
                let finished=clock();
                finished>=at&&finished<deadline&&finished<limits.consent_expires_at_ms&&
                check_consent(identity,selection.agent,&consent,finished,20_000).is_some_and(|c|c.allows(required))&&
                wire_fence.clear()&&stop_clear()
            });
        Ok(result)
    }
    pub(crate) fn approved_fixed_turn<T,S>(
        selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard,
        issue:&str,claim_key:&str,return_key:&str,
        limits:aegis_node_core::device::windows_runtime::FixedTurnLimits,
        evidence:&crate::windows_trial_evidence::TrialEvidence,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        power:&mut aegis_node_core::windows_power::PowerRecovery,
        source:&mut S,clock:T,fence:&crate::windows_https::RequestFence<'_>,mut stop_clear:impl FnMut()->bool,
    )->Result<aegis_node_core::device::windows_runtime::FixedTurnResult,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        if receipt_dir==key_dir||!crate::exact_cpu_contract::safe_id(issue)||!stop_clear(){return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,result)=windows_pairing::recover_native_read_with_activation(receipt_dir,ORIGIN,selection.owner,selection.agent,
            &mut crypto,clock,|origin,payload|crate::windows_https::dispatch_status_fenced(origin,payload,fence),|r,status,activation,bearer,handle|{
                execute_approved_turn(&selection,r,status,activation,bearer,handle,installation,
                    issue,claim_key,return_key,limits,evidence,power_policy,power,source,clock,fence,&mut stop_clear,||true)
            })?;
        Ok(result)
    }
    /// Open the socket inside the existing sealed receipt callback and read
    /// the cursor head AFTER upgrade. Only the handle and numeric head escape;
    /// no bearer is returned to the host. Every later turn revalidates authority.
    pub(crate) fn open_hint_stream<T,S>(selection:Selection<'_>,receipt_dir:&Path,key_dir:&Path,slot_tag:&[u8;32],
        expected:&crate::device_authority::DeviceIdentity,after:u64,
        evidence:&crate::windows_trial_evidence::TrialEvidence,source:&mut S,clock:T,
        signals:&crate::windows_stream_signal::Signals,session_deadline:u64,
        mut stop_clear:impl FnMut()->bool)->Result<Option<(crate::windows_https::HintStream,u64,u64)>,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        if receipt_dir==key_dir||!stop_clear(){return Err(EnrollError::Invalid);}
        let fence=crate::windows_https::RequestFence::new(signals,session_deadline.saturating_sub(clock()))
            .map_err(|_|EnrollError::Invalid)?;
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,result)=windows_pairing::recover_native_read_with_activation(
            receipt_dir,ORIGIN,selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|crate::windows_https::dispatch_status_fenced(origin,payload,&fence),|r,status,activation,bearer,_|{
                let now=clock();
                let consent=source.current_cpu_time(selection.agent).ok_or(EnrollError::Invalid)?;
                let window=crate::device_authority::check_consent(expected,selection.agent,&consent,now,20_000)
                    .ok_or(EnrollError::Invalid)?;
                if &r.binding.identity!=expected||!activation.is_some_and(|a|evidence.matches_approval(a))||
                    crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_none()||
                    !stop_clear(){return Err(EnrollError::Invalid);}
                let expiry=window.expires_at_ms.min(r.agent_expires_at_ms).min(r.binding.expires_at_ms).min(session_deadline);
                if expiry<=now{return Err(EnrollError::Invalid);}
                let stream=match crate::windows_https::connect_hint_stream(ORIGIN,bearer,signals,expiry.saturating_sub(clock())).map_err(|_|EnrollError::Uncertain)?{
                    crate::windows_https::StreamOpen::Ready(stream)=>stream,
                    crate::windows_https::StreamOpen::Retry=>return Ok(None),
                    crate::windows_https::StreamOpen::End=>return Err(EnrollError::Invalid),
                };
                if !stop_clear()||clock()>=expiry{return Err(EnrollError::Invalid);}
                let catchup=crate::windows_https::RequestFence::new(signals,expiry.saturating_sub(clock()))
                    .map_err(|_|EnrollError::Invalid)?;
                let raw=crate::windows_https::dispatch_next_event_fenced(ORIGIN,bearer,after,&catchup).map_err(|_|EnrollError::Uncertain)?;
                if !stop_clear()||clock()>=expiry{return Err(EnrollError::Invalid);}
                let head=crate::windows_event_turn::catchup_head(&raw,after).map_err(|_|EnrollError::Uncertain)?;
                Ok(Some((stream,head,expiry)))
            })?;
        Ok(result)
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
        let Some(seq)=cursor.pending()else{return Ok(cursor.confirmed().is_some());};
        let Some(after)=seq.checked_sub(1)else{return Ok(false);};
        if receipt_dir==key_dir||!stop_clear(){return Ok(false);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,result)=windows_pairing::recover_native_read_with_activation(
            receipt_dir,ORIGIN,selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|crate::windows_https::dispatch_status_fenced(origin,payload,fence),|r,status,_activation,bearer,_|{
                let now=clock();
                if &r.binding.identity!=expected||
                    crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_none()||
                    !stop_clear()||source.current_cpu_time(selection.agent).and_then(|c|
                        crate::device_authority::check_consent(expected,selection.agent,&c,now,20_000)).is_none(){
                    return Ok(false);
                }
                let raw=crate::windows_https::dispatch_next_event_fenced(ORIGIN,bearer,after,fence).map_err(|_|EnrollError::Uncertain)?;
                let result=wake_one(after,Some(seq),clock(),|_|Ok(raw),|event,kind,issue|{
                    let Some(issue)=issue.filter(|_|kind=="NEW_MISSION_AVAILABLE"&&event==seq)else{return EventDisposition::ReconcileRequired;};
                    let (_,key)=event_keys(slot_tag,&expected.node,event,issue);
                    if installation.has_verified_event_return(&expected.node,selection.agent,expected.key_generation,issue,&key){
                        EventDisposition::Confirmed
                    }else{EventDisposition::ReconcileRequired}
                },|old,new|{
                    let at=clock();
                    let still_authorized=at>=now&&stop_clear()&&
                        crate::device_authority::verified_status_deadline(&r.binding,status,20_000,at).is_some()&&
                        source.current_cpu_time(selection.agent).and_then(|c|
                            crate::device_authority::check_consent(expected,selection.agent,&c,at,20_000)).is_some();
                    if still_authorized&&cursor.confirm(old,new){Ok(())}else{Err(())}
                });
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
        evidence:&crate::windows_trial_evidence::TrialEvidence,
        power_policy:aegis_node_core::windows_power::ContinuousPowerPolicy,
        power:&mut aegis_node_core::windows_power::PowerRecovery,
        source:&mut S,clock:T,fence:&crate::windows_https::RequestFence<'_>,
        mut stop_clear:impl FnMut()->bool,
    )->Result<crate::windows_event_turn::WakeResult,EnrollError>
    where T:Fn()->u64+Copy,S:crate::device_authority::DeviceConsentSource{
        use crate::windows_event_turn::{wake_one,EventDisposition,WakeResult};
        use aegis_node_core::device::windows_runtime::FixedTurnResult;
        let Some(after)=cursor.confirmed()else{return Ok(WakeResult::ReconcileRequired);};
        let Some(seq)=hint else{return Ok(WakeResult::Idle);};
        if seq<=after{return Ok(WakeResult::AlreadyConfirmed);}
        if !stop_clear()||receipt_dir==key_dir{return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (_,_,result)=windows_pairing::recover_native_read_with_activation(
            receipt_dir,ORIGIN,selection.owner,selection.agent,&mut crypto,clock,
            |origin,payload|crate::windows_https::dispatch_status_fenced(origin,payload,fence),|r,status,activation,bearer,handle|{
                let now=clock();
                if &r.binding.identity!=expected||!activation.is_some_and(|a|evidence.matches_approval(a))||
                    crate::device_authority::verified_status_deadline(&r.binding,status,20_000,now).is_none()||
                    !stop_clear()||source.current_cpu_time(selection.agent).and_then(|c|
                        crate::device_authority::check_consent(expected,selection.agent,&c,now,20_000)).is_none(){
                    return Ok(WakeResult::ReconcileRequired);
                }
                let raw=crate::windows_https::dispatch_next_event_fenced(ORIGIN,bearer,after,fence).map_err(|_|EnrollError::Uncertain)?;
                if !stop_clear(){return Ok(WakeResult::ReconcileRequired);}
                let cursor=std::cell::RefCell::new(cursor);
                let confirmation=std::cell::Cell::new(None);
                let result=wake_one(after,Some(seq),clock(),|_|Ok(raw),|event,kind,issue|{
                    // Never pretend a non-CPU event was handled. Preserve the
                    // cursor for its actual handler/owner reconciliation.
                    let Some(issue)=issue.filter(|_|kind=="NEW_MISSION_AVAILABLE")else{return EventDisposition::ReconcileRequired;};
                    let (claim,returned)=event_keys(slot_tag,&expected.node,event,issue);
                    match execute_approved_turn(&selection,r,status,activation,bearer,handle,installation,
                        issue,&claim,&returned,limits,evidence,power_policy,power,source,clock,fence,&mut stop_clear,
                        ||cursor.borrow_mut().begin(event)){
                        Ok(FixedTurnResult::SubmittedForReview)=>EventDisposition::Confirmed,
                        _=>EventDisposition::ReconcileRequired,
                    }
                },|old,new|{confirmation.set(Some((old,new)));Ok(())});
                // A terminal journal receipt is necessary, not permission
                // to advance after this owner session has ended. Preserve
                // pending for exact receipt reconciliation on a later Start.
                if let Some((old,new))=confirmation.get(){
                    let at=clock();
                    let authorized=at>=now&&at<limits.consent_expires_at_ms&&
                        at<limits.qualification_expires_at_ms&&stop_clear()&&
                        crate::device_authority::verified_status_deadline(&r.binding,status,20_000,at).is_some()&&
                        source.current_cpu_time(selection.agent).and_then(|c|
                            crate::device_authority::check_consent(expected,selection.agent,&c,at,20_000)).is_some();
                    if !authorized||!cursor.borrow_mut().confirm(old,new){return Ok(WakeResult::ReconcileRequired);}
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
        let (r,_,(state,proof))=windows_pairing::recover_native_read(receipt_dir,ORIGIN,selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,|r,_status,bearer,handle|{
                let found=installation.with_original_return(&r.binding.identity.node,selection.agent,lease,|c,raw,intent|{
                    let payload=crate::return_receipt::fixed_return_payload(raw,intent,c,ORIGIN,handle,
                        DeviceKeyVault::sha256).map_err(|_|EnrollError::Invalid)?;
                    let reply=crate::windows_https::dispatch_return_receipt(ORIGIN,bearer,payload)
                        .map_err(|_|EnrollError::Uncertain)?;
                    let state=crate::return_receipt::parse_fixed_return(&reply,c).map_err(|_|EnrollError::Invalid)?;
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
pub(crate) use native::{pair_native,recover_native,recover_selected,recover_claim,recover_return,approved_fixed_turn,approved_event,report_trial,inspect_activation,open_hint_stream,recover_pending_event};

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
                assert!(url.starts_with(&format!("{ORIGIN}/oauth/authorize?")));
                assert!(url.contains("client_id=aegisnode_windows"));
                assert!(url.contains("code_challenge_method=S256"));
                assert!(!url.contains("code_verifier"));
                Err(())
            },||100,|_,_|panic!("no dispatch"));
        assert!(r.is_err());
    }
}
