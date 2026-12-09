//! Windows host composition for the previously tested device transaction.
//! Internal and inactive until trusted identity selection, vetted signing,
//! HTTPS dispatch, installer and independent acceptance are all available.
//! Browser invocation is not proof of login or authorization.
use crate::{node_pop::{self,DeviceCrypto},node_enrollment,
    personal_enrollment::{EnrollError,PersonalEnrollmentVault},
    windows_loopback::{self,Listener},
    windows_pairing::{self,Pending,PairingReceipt}};
use std::time::{Duration,Instant};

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
    mut random:R,open_browser:B,mut clock:T,dispatch:F)->Result<PairingReceipt,EnrollError>
where V:PersonalEnrollmentVault,C:DeviceCrypto,R:FnMut(&mut [u8])->Result<(),()>,
    B:FnOnce(&str)->Result<(),()>,T:FnMut()->u64,
    F:FnOnce(&str,&[(&str,&str)])->Result<Vec<u8>,()>{
    if !node_enrollment::id(selection.owner,"own_")||!node_enrollment::id(selection.agent,"agt_"){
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
    open_browser(&url.0).map_err(|_|EnrollError::Invalid)?;
    let returned=listener.wait(&p,end.saturating_duration_since(Instant::now()))
        .map_err(|_|EnrollError::Invalid)?;
    windows_pairing::exchange(vault,&p,&returned.borrowed(),crypto,&mut clock,dispatch)
}

#[cfg(windows)]
mod native{
    use super::*;
    use std::{ffi::c_void,ptr};
    #[link(name="bcrypt")]
    extern "system"{fn BCryptGenRandom(algorithm:*mut c_void,buffer:*mut u8,length:u32,flags:u32)->i32;}
    #[link(name="shell32")]
    extern "system"{fn ShellExecuteW(window:*mut c_void,operation:*const u16,file:*const u16,
        parameters:*const u16,directory:*const u16,show:i32)->*mut c_void;}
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
    // Caller supplies independently verified signer; the Windows UI must
    // handle cancellation and foreground restoration. Fixed HTTPS only.
    pub(crate) fn pair_native<N,T>(selection:Selection<'_>,dir:&std::path::Path,
        native:N,clock:T)->Result<PairingReceipt,EnrollError>
    where N:crate::native_device_crypto::NativeKeyOps,T:FnMut()->u64{
        let mut crypto=crate::native_device_crypto::NativeDeviceCrypto::bind(native,node_enrollment::Platform::Windows)
            .map_err(|_|EnrollError::Invalid)?;
        let mut vault=windows_pairing::NativeVault::new(dir);
        pair(selection,&mut vault,&mut crypto,random,open_browser,clock,crate::windows_https::dispatch)
    }

    // Same fixed origin and pinned native signer as fresh pairing. The host
    // supplies the existing authenticated Connect status dispatcher. Never
    // fall back to pairing on recovery failure or return a work grant.
    pub(crate) fn recover_native<N,F,T>(selection:Selection<'_>,dir:&std::path::Path,
        native:N,clock:T,dispatch:F)->Result<(PairingReceipt,node_enrollment::StatusEvidence),EnrollError>
    where N:crate::native_device_crypto::NativeKeyOps,T:FnMut()->u64,
        F:FnOnce(&str,&[u8])->Result<Vec<u8>,()>{
        let mut crypto=crate::native_device_crypto::NativeDeviceCrypto::bind(native,node_enrollment::Platform::Windows)
            .map_err(|_|EnrollError::Invalid)?;
        windows_pairing::recover_native_status(dir,ORIGIN,selection.owner,selection.agent,&mut crypto,clock,dispatch)
    }
}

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
