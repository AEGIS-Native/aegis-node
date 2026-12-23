//! Private Windows enrollment-record storage primitive. Uses the existing
//! verified local NTFS/ACL I/O boundary. No new identity, enrollment transport,
//! key generator, worker activation or credential export interface.
//! DPAPI is current-user scoped, not a sandbox against same-account code.
//! Keep production disabled until installer, authenticated recovery and
//! namespace/power-loss durability gates are proven.
use super::snapshot::Result;
pub use super::snapshot::StoreError;
use super::windows_snapshot::{absent,directory_chain,file,publish_new};
use std::{ffi::c_void,fs::File,io::{Read,Write},path::{Path,PathBuf},ptr};

const MAX_RECORD:usize=16_384;
const MAX_SEALED:usize=65_536;
const UI_FORBIDDEN:u32=1;
const DOMAIN:&[u8]=b"aegis-node/windows/enrollment-record/v1";
#[repr(C)]
struct Blob{len:u32,data:*mut u8}
#[link(name="crypt32")]
extern "system"{
    fn CryptProtectData(input:*const Blob,description:*const u16,entropy:*const Blob,
        reserved:*mut c_void,prompt:*mut c_void,flags:u32,output:*mut Blob)->i32;
    fn CryptUnprotectData(input:*const Blob,description:*mut *mut u16,entropy:*const Blob,
        reserved:*mut c_void,prompt:*mut c_void,flags:u32,output:*mut Blob)->i32;
}
#[link(name="kernel32")]
extern "system"{fn LocalFree(p:*mut c_void)->*mut c_void;}
struct LocalBlob(Blob);
impl Drop for LocalBlob{
    fn drop(&mut self){
        if !self.0.data.is_null(){
            // DPAPI owns this allocation; wipe before returning it.
            for i in 0..self.0.len as usize{
                unsafe{ptr::write_volatile(self.0.data.add(i),0);}
            }
            unsafe{LocalFree(self.0.data.cast());}
        }
    }
}
pub(super) struct SecretRecord(Vec<u8>);
impl SecretRecord{
    pub(super) fn bytes(&self)->&[u8]{&self.0}
}
impl Drop for SecretRecord{
    fn drop(&mut self){for b in &mut self.0{unsafe{ptr::write_volatile(b,0);}}}
}
fn invalid<T>()->Result<T>{Err(StoreError::Corrupt)}
fn entropy(tag:&[u8;32])->Vec<u8>{
    let mut v=DOMAIN.to_vec();v.extend(tag);v
}
fn protect(input:&[u8],tag:&[u8;32],decrypt:bool)->Result<Vec<u8>>{
    let limit=if decrypt{MAX_SEALED}else{MAX_RECORD};
    if tag==&[0;32]||input.is_empty()||input.len()>limit{return invalid();}
    let entropy_bytes=entropy(tag);
    let data=Blob{len:input.len() as u32,data:input.as_ptr() as *mut u8};
    let e=Blob{len:entropy_bytes.len() as u32,data:entropy_bytes.as_ptr() as *mut u8};
    // Keep backing allocation alive across the FFI call. (The entropy
    // backing bytes are not secret, but must not be freed before use.)
    let mut out=LocalBlob(Blob{len:0,data:ptr::null_mut()});
    let rc=unsafe{
        if decrypt{CryptUnprotectData(&data,ptr::null_mut(),&e,ptr::null_mut(),ptr::null_mut(),UI_FORBIDDEN,&mut out.0)}
        else{CryptProtectData(&data,ptr::null(),&e,ptr::null_mut(),ptr::null_mut(),UI_FORBIDDEN,&mut out.0)}
    };
    let limit=if decrypt{MAX_RECORD}else{MAX_SEALED};
    if rc==0||out.0.data.is_null()||out.0.len==0||out.0.len as usize>limit{return invalid();}
    Ok(unsafe{std::slice::from_raw_parts(out.0.data,out.0.len as usize)}.to_vec())
}
fn bounded(f:&mut File,max:usize)->Result<Vec<u8>>{
    let mut bytes=Vec::new();f.take((max+1) as u64).read_to_end(&mut bytes)?;
    if bytes.is_empty()||bytes.len()>max{return invalid();}
    Ok(bytes)
}

// Separate private installer directory, distinct from the device budget
// ledger. Same enrollment intent/combined record contract as existing
// PersonalEnrollmentVault; no second identity or mutable token database.
pub struct CredentialVault{
    dir:PathBuf,_directories:Vec<File>,_lock:File,volume:u32,tag:[u8;32],
    may_publish:bool,read_allowed:bool,
}
impl CredentialVault{
    fn open(dir:&Path,tag:&[u8;32],fresh:bool)->Result<Self>{
        if tag==&[0;32]{return invalid();}
        let (directories,volume)=directory_chain(dir)?;
        let intent=dir.join("enrollment.intent");
        let record=dir.join("enrollment.sealed");
        let staged=dir.join("enrollment.next");
        if fresh&&(!absent(&intent)?||!absent(&record)?||!absent(&staged)?){
            return Err(StoreError::Exists);
        }
        let mut lock=file(&intent,fresh,fresh,volume)?;
        if fresh{
            // Permanent single-use reservation before any future exchange.
            lock.write_all(tag)?;lock.sync_all()?;
            if !absent(&record)?||!absent(&staged)?{return Err(StoreError::Exists);}
        }else{
            if bounded(&mut lock,32)?.as_slice()!=tag{return invalid();}
            if absent(&record)?||!absent(&staged)?{return Err(StoreError::RecoveryRequired);}
        }
        Ok(Self{dir:dir.into(),_directories:directories,_lock:lock,volume,tag:*tag,may_publish:fresh,read_allowed:!fresh})
    }
    pub fn reserve(dir:&Path,tag:&[u8;32])->std::result::Result<Self,StoreError>{Self::open(dir,tag,true)}
    pub(super) fn reopen(dir:&Path,tag:&[u8;32])->Result<Self>{Self::open(dir,tag,false)}
    pub fn publish(&mut self,tag:&[u8;32],record:&[u8])->std::result::Result<(),StoreError>{
        // Consume the single publish right even on failure. Never retry an
        // uncertain exchange or overwrite a prior committed credential.
        if !self.may_publish{return Err(StoreError::RecoveryRequired);}
        self.may_publish=false;
        if tag!=&self.tag{return invalid();}
        let path=self.dir.join("enrollment.sealed");
        let next=self.dir.join("enrollment.next");
        if !absent(&path)?||!absent(&next)?{return Err(StoreError::Exists);}
        let sealed=protect(record,tag,false)?;
        let mut f=file(&next,true,true,self.volume)?;
        f.write_all(&sealed)?;f.sync_all()?;drop(f);
        publish_new(&next,&path)?;
        let mut f=file(&path,false,true,self.volume)?;
        f.sync_all()?;
        if bounded(&mut f,MAX_SEALED)?!=sealed{return invalid();}
        let checked=SecretRecord(protect(&sealed,tag,true)?);
        if checked.bytes()!=record{return invalid();}
        self.read_allowed=true;
        Ok(())
    }
    // Trusted in-process adapter only: reopen under the same lock, decrypt
    // for the duration of the callback, and wipe the backing record on drop.
    // No file, FFI, command, or network export is added. The caller must
    // independently validate binding and current remote status before use.
    pub fn inspect_existing<T>(dir:&Path,tag:&[u8;32],inspect:impl FnOnce(&[u8])->T)
        ->std::result::Result<T,StoreError>{
        let vault=Self::reopen(dir,tag)?;
        let record=vault.read_existing()?;
        Ok(inspect(record.bytes()))
    }

    // Does not certify the credential or a recovered binding. Caller must
    // use the existing authenticated receipt/status verifier and pinned key.
    pub(super) fn read_existing(&self)->Result<SecretRecord>{
        if !self.read_allowed||!absent(&self.dir.join("enrollment.next"))?{return Err(StoreError::RecoveryRequired);}
        let mut f=file(&self.dir.join("enrollment.sealed"),false,false,self.volume)?;
        let bytes=bounded(&mut f,MAX_SEALED)?;
        Ok(SecretRecord(protect(&bytes,&self.tag,true)?))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::atomic::{AtomicU64,Ordering};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let p=std::env::temp_dir().join(format!("aegis-node-win-vault-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
            super::super::windows_acl::create_test_directory(&p,false);Self(p)
        }
    }
    impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    const TAG:[u8;32]=[7;32];
    const FIXTURE:&[u8]=b"synthetic enrollment record; not a real credential";
    #[test]fn dpapi_roundtrip_and_wrong_intent_denial(){
        let sealed=protect(FIXTURE,&TAG,false).unwrap();
        assert_ne!(sealed.as_slice(),FIXTURE);
        assert_eq!(SecretRecord(protect(&sealed,&TAG,true).unwrap()).bytes(),FIXTURE);
        assert!(protect(&sealed,&[8;32],true).is_err());
    }
    #[test]fn protected_record_publish_and_reopen_once(){
        let t=Temp::new();
        let mut v=CredentialVault::reserve(&t.0,&TAG).unwrap();
        assert!(CredentialVault::reserve(&t.0,&TAG).is_err());
        v.publish(&TAG,FIXTURE).unwrap();
        assert!(v.publish(&TAG,FIXTURE).is_err());
        assert_eq!(v.read_existing().unwrap().bytes(),FIXTURE);
        drop(v);
        let bytes=std::fs::read(t.0.join("enrollment.sealed")).unwrap();
        assert_ne!(bytes.as_slice(),FIXTURE);
        assert!(!bytes.windows(FIXTURE.len()).any(|w|w==FIXTURE));
        assert!(CredentialVault::reopen(&t.0,&[8;32]).is_err());
        let v=CredentialVault::reopen(&t.0,&TAG).unwrap();
        assert_eq!(v.read_existing().unwrap().bytes(),FIXTURE);
        drop(v);
        assert!(CredentialVault::inspect_existing(&t.0,&[8;32],|_|panic!("wrong intent")).is_err());
        assert!(CredentialVault::inspect_existing(&t.0,&TAG,|r|r==FIXTURE).unwrap());
    }
    #[test]fn failed_publish_denies_live_read_and_retry(){
        let t=Temp::new();
        let mut v=CredentialVault::reserve(&t.0,&TAG).unwrap();
        assert!(v.read_existing().is_err());
        assert!(v.publish(&[8;32],FIXTURE).is_err());
        assert!(v.publish(&TAG,FIXTURE).is_err());
        assert!(v.read_existing().is_err());
        assert!(!t.0.join("enrollment.sealed").exists());
    }
    #[test]fn interrupted_reservation_never_reopens_as_fresh(){
        let t=Temp::new();
        let v=CredentialVault::reserve(&t.0,&TAG).unwrap();drop(v);
        assert!(CredentialVault::reopen(&t.0,&TAG).is_err());
        assert!(CredentialVault::reserve(&t.0,&TAG).is_err());
        assert!(!t.0.join("enrollment.sealed").exists());
    }
    #[test]fn corrupted_or_staged_record_denies_recovery(){
        let t=Temp::new();
        let mut v=CredentialVault::reserve(&t.0,&TAG).unwrap();
        v.publish(&TAG,FIXTURE).unwrap();drop(v);
        std::fs::write(t.0.join("enrollment.sealed"),b"corrupt").unwrap();
        let v=CredentialVault::reopen(&t.0,&TAG).unwrap();
        assert!(v.read_existing().is_err());drop(v);
        std::fs::write(t.0.join("enrollment.next"),b"unfinished").unwrap();
        assert!(CredentialVault::reopen(&t.0,&TAG).is_err());
        assert!(t.0.join("enrollment.next").exists());
    }
}
