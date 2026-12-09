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
    let returned=listener.wait_cancel(&p,end.saturating_duration_since(Instant::now()),||cancel.cancelled());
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
            &mut crypto,clock,crate::windows_https::dispatch_status,|r,bearer,_handle|{
                installation.with_original_claim(&r.binding.identity.node,selection.agent,|hold|{
                    let raw=crate::windows_https::dispatch_claim_receipt(ORIGIN,bearer,hold)
                        .map_err(|_|EnrollError::Uncertain)?;
                    crate::claim_receipt::parse_cpu_claim_data(&raw,hold).map_err(|_|EnrollError::Invalid)
                }).ok_or(EnrollError::Invalid)?
            })?;
        Ok(receipt)
    }

    pub(crate) fn recover_return<T>(selection:Selection<'_>,receipt_dir:&Path,
        key_dir:&Path,slot_tag:&[u8;32],clock:T,
        installation:&aegis_node_core::device::windows_runtime::InstallationGuard,lease:&str,record:bool)
        ->Result<crate::return_receipt::ReturnState,EnrollError>
    where T:FnMut()->u64{
        if receipt_dir==key_dir||!crate::exact_cpu_contract::safe_id(lease){return Err(EnrollError::Invalid);}
        let mut crypto=bind_existing(key_dir,slot_tag)?;
        let (r,_,(state,proof))=windows_pairing::recover_native_read(receipt_dir,ORIGIN,selection.owner,selection.agent,
            &mut crypto,clock,crate::windows_https::dispatch_status,|r,bearer,handle|{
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
pub(crate) use native::{pair_native,recover_native,recover_selected,recover_claim,recover_return};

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
