//! Owner-private immutable consent generation and irreversible local stop.
//! Separate from enrollment and CPU history. Reuse DPAPI, original private
//! NTFS pinning and create-new publication. No automatic renewal or resume.
//! Same-user administrative rollback is outside the existing ACL threat
//! model. No new credentials, remote calls, or capability grants.
use super::{snapshot::{Result,StoreError},windows_credential::CredentialVault,
    windows_snapshot::{absent,directory_chain,file,pin_read_only_file}};
use std::{fs::File,io::Write,path::{Path,PathBuf}};
const STOP:&str="owner.stop";
pub struct ConsentRoot{
    dir:PathBuf,
    _roots:Vec<Vec<File>>,
    volume:u32,
}
pub struct ProtectedConsent{
    root:ConsentRoot,
    _vault:CredentialVault,
    _sealed:File,
}
impl ConsentRoot{
    pub(super) fn open(dir:&Path,roots:Vec<Vec<File>>)->Result<Self>{
        let (_chain,volume)=directory_chain(dir)?;
        Ok(Self{dir:dir.to_owned(),_roots:roots,volume})
    }
    // Unknown, present, inaccessible, malformed or reparse stop marker all
    // deny. Never remove this marker and never interpret its contents as a
    // grant. The independent stop command need not acquire the vault lock.
    pub fn stop_clear(&self)->bool{
        matches!(absent(&self.dir.join(STOP)),Ok(true))
    }
    pub fn stop(&self)->Result<()>{
        let p=self.dir.join(STOP);
        if !absent(&p)?{return Ok(());}
        let mut f=match file(&p,true,true,self.volume){
            Ok(f)=>f,
            Err(e)=>{if matches!(absent(&p),Ok(false)){return Ok(());}return Err(e);}
        };
        f.write_all(b"AEGIS_OWNER_STOP_V1\n")?;
        f.sync_all()?;
        Ok(())
    }
    /// New explicitly confirmed generation only. Never overwrite or repair.
    /// Caller must supply a domain-separated installation/identity tag.
    pub fn create(self,tag:&[u8;32],record:&[u8])->Result<()>{
        if !self.stop_clear()||record.is_empty()||record.len()>4096||
            !std::fs::read_dir(&self.dir).is_ok_and(|mut it|it.next().is_none()){
            return Err(StoreError::RecoveryRequired);
        }
        let mut vault=CredentialVault::reserve(&self.dir,tag)?;
        if !self.stop_clear(){return Err(StoreError::RecoveryRequired);}
        vault.publish(tag,record)?;
        if !self.stop_clear(){return Err(StoreError::RecoveryRequired);}
        Ok(())
    }
    /// Hold original directory chains, immutable sealed file and original
    /// vault lock for the entire foreground runtime. Only stop is mutable.
    /// The non-secret policy is decoded by the trusted in-process adapter.
    pub fn read<T>(self,tag:&[u8;32],decode:impl FnOnce(&[u8])->Option<T>)->Result<(ProtectedConsent,T)>{
        if !self.stop_clear(){return Err(StoreError::RecoveryRequired);}
        let vault=CredentialVault::reopen(&self.dir,tag)?;
        let record=vault.read_existing()?;
        if record.bytes().len()>4096{return Err(StoreError::Corrupt);}
        let value=decode(record.bytes()).ok_or(StoreError::Corrupt)?;
        let sealed=pin_read_only_file(&self.dir.join("enrollment.sealed"),self.volume)?;
        if !self.stop_clear(){return Err(StoreError::RecoveryRequired);}
        Ok((ProtectedConsent{root:self,_vault:vault,_sealed:sealed},value))
    }
}
impl ProtectedConsent{
    pub fn stop_clear(&self)->bool{self.root.stop_clear()}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn permanent_stop_denies_reopen_without_touching_enrollment(){
        let dir=std::env::temp_dir().join(format!("aegis-owner-consent-{}",std::process::id()));
        super::super::windows_acl::create_test_directory(&dir,false);
        let root=||ConsentRoot::open(&dir,vec![]).unwrap();
        let tag=[42;32];
        root().create(&tag,b"owner policy").unwrap();
        let (guard,value)=root().read(&tag,|v|Some(v.to_vec())).unwrap();
        assert_eq!(value,b"owner policy");
        assert!(guard.stop_clear());
        root().stop().unwrap();
        assert!(!guard.stop_clear());
        drop(guard);
        assert!(root().read(&tag,|_|Some(())).is_err());
        assert!(root().create(&tag,b"new policy").is_err());
        assert!(dir.join("enrollment.sealed").is_file());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
