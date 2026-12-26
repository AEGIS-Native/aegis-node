//! Windows protected Ed25519 seed slot. No custom Ed25519 implementation.
//! Uses the existing current-user DPAPI, ACL and single-use publication
//! primitive. Only the trusted in-process provider may borrow key bytes;
//! never expose to an external process, FFI response, network or log.
//! Ed25519 is ed25519-dalek 2.2.0 (zeroize) through device::ed25519_seed; the seed never leaves this module.
use super::windows_credential::{CredentialVault,StoreError};
use std::{ffi::c_void,path::Path,ptr};

const PREFIX:&[u8]=b"AEGISNODE-WINDOWS-ED25519-SEED-V1\0";
const BCRYPT_USE_SYSTEM_PREFERRED_RNG:u32=2;
#[link(name="bcrypt")]
extern "system"{
    fn BCryptGenRandom(algorithm:*mut c_void,buffer:*mut u8,length:u32,flags:u32)->i32;
}
struct SeedRecord(Vec<u8>);
impl Drop for SeedRecord{
    fn drop(&mut self){for b in &mut self.0{unsafe{ptr::write_volatile(b,0);}}}
}
fn random_seed()->std::result::Result<SeedRecord,StoreError>{
    let mut record=SeedRecord(PREFIX.to_vec());record.0.resize(PREFIX.len()+32,0);
    let rc=unsafe{BCryptGenRandom(ptr::null_mut(),record.0[PREFIX.len()..].as_mut_ptr(),32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)};
    if rc!=0||record.0[PREFIX.len()..].iter().all(|b|*b==0){return Err(StoreError::Corrupt);}
    Ok(record)
}
/// Private installer key directory (distinct from enrollment and device
/// budget directories). Tag must be the stable installer-selected key-slot
/// tag, domain-separated from the OAuth enrollment intent. No key rotation,
/// auto-recreation or overwrite after uncertain publication.
pub struct DeviceKeyVault(CredentialVault);
impl DeviceKeyVault{
    pub fn initialize(dir:&Path,slot_tag:&[u8;32])->std::result::Result<Self,StoreError>{
        let mut vault=CredentialVault::reserve(dir,slot_tag)?;
        let seed=random_seed()?;
        vault.publish(slot_tag,&seed.0)?;
        Ok(Self(vault))
    }
    pub fn reopen(dir:&Path,slot_tag:&[u8;32])->std::result::Result<Self,StoreError>{
        let v=Self(CredentialVault::reopen(dir,slot_tag)?);
        v.with_seed(|_|())?;
        Ok(v)
    }
    /// Trusted in-process cryptographic provider only; caller must not retain
    /// a copy of the seed or pass it to a process, tool, log or response.
    /// The returned value is intended for public key/signature results.
    /// This is NOT a non-exportable hardware key and NOT a sandbox.
    pub(crate) fn with_seed<T>(&self,op:impl FnOnce(&[u8;32])->T)->std::result::Result<T,StoreError>{
        let secret=self.0.read_existing()?;
        let raw=secret.bytes().strip_prefix(PREFIX).ok_or(StoreError::Corrupt)?;
        let seed:&[u8;32]=raw.try_into().map_err(|_|StoreError::Corrupt)?;
        if seed==&[0;32]{return Err(StoreError::Corrupt);}
        Ok(op(seed))
    }
    /// Public key of the protected seed (32 bytes). The seed is borrowed inside the call.
    pub fn public_key(&self)->std::result::Result<[u8;32],StoreError>{self.with_seed(super::ed25519_seed::public_key)}
    /// RFC 8032 Ed25519 signature of `message` with the protected seed (64 bytes). Deterministic;
    /// no SigningKey, seed or reference to either leaves the call.
    pub fn sign_ed25519(&self,message:&[u8])->std::result::Result<[u8;64],StoreError>{
        self.with_seed(|s|super::ed25519_seed::sign(s,message))
    }
    /// SHA-256 for the adapter NativeKeyOps binding (no key involved).
    pub fn sha256(bytes:&[u8])->[u8;32]{super::ed25519_seed::sha256(bytes)}
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64,Ordering};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let p=std::env::temp_dir().join(format!("aegis-node-win-key-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
            super::super::windows_acl::create_test_directory(&p,false);Self(p)
        }
    }
    impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    const TAG:[u8;32]=[11;32];
    #[test]fn system_random_seed_is_not_all_zero_and_distinct(){
        let a=random_seed().unwrap();let b=random_seed().unwrap();
        assert!(a.0[PREFIX.len()..].iter().any(|b|*b!=0));assert!(a.0!=b.0);
    }
    #[test]fn protected_seed_is_stable_after_reopen_and_not_overwritten(){
        let t=Temp::new();let v=DeviceKeyVault::initialize(&t.0,&TAG).unwrap();
        // Test comparison only: keep the first seed in a wiping buffer,
        // do not print or persist its plaintext.
        let expected=SeedRecord(v.with_seed(|s|s.to_vec()).unwrap());
        assert!(DeviceKeyVault::initialize(&t.0,&TAG).is_err());
        drop(v);
        let disk=std::fs::read(t.0.join("enrollment.sealed")).unwrap();
        assert!(!disk.windows(32).any(|w|w==expected.0.as_slice()));
        assert!(DeviceKeyVault::reopen(&t.0,&[12;32]).is_err());
        let v=DeviceKeyVault::reopen(&t.0,&TAG).unwrap();
        assert!(v.with_seed(|s|s.as_slice()==expected.0.as_slice()).unwrap());
    }
    #[test]fn vault_signs_with_the_protected_seed_and_the_public_key_is_stable_after_reopen(){
        let t=Temp::new();let v=DeviceKeyVault::initialize(&t.0,&TAG).unwrap();
        let pk=v.public_key().unwrap();let sig=v.sign_ed25519(b"x").unwrap();
        drop(v);
        let v=DeviceKeyVault::reopen(&t.0,&TAG).unwrap();
        assert_eq!(v.public_key().unwrap(),pk);assert_eq!(v.sign_ed25519(b"x").unwrap(),sig);
        ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap().verify_strict(b"x",&ed25519_dalek::Signature::from_bytes(&sig)).unwrap();
        assert_eq!(DeviceKeyVault::sha256(b"abc")[0],0xba);
    }
    #[test]fn ordinary_receipt_cannot_be_used_as_seed(){
        let t=Temp::new();let mut v=CredentialVault::reserve(&t.0,&TAG).unwrap();
        v.publish(&TAG,b"not a key").unwrap();drop(v);
        assert!(DeviceKeyVault::reopen(&t.0,&TAG).is_err());
    }
}
