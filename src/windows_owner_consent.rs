//! Owner-private immutable consent generation and irreversible local stop.
//! Separate from enrollment and CPU history. Reuse DPAPI, original private
//! NTFS pinning and create-new publication. No automatic renewal or resume.
//! Same-user administrative rollback is outside the existing ACL threat
//! model. No new credentials, remote calls, or capability grants.
use super::{snapshot::{Result,StoreError},windows_credential::CredentialVault,
    windows_snapshot::{absent,directory_chain,file,pin_read_only_file}};
use std::{fs::File,io::{Read,Write},path::{Path,PathBuf}};
const STOP:&str="owner.stop";
struct ConsentRoot{
    dir:PathBuf,
    _roots:Vec<Vec<File>>,
    volume:u32,
}
pub struct ProtectedConsent{
    root:ConsentRoot,
    _vault:CredentialVault,
    _sealed:File,
    _installation_identity:Option<File>,
}
// Only the original receipt root selects a policy. No caller-supplied
// generation path. The append-only generation directory is the selector.
const POLICY_DIR:&str="owner-consent-v1";
const CONTROL:&str="control.lock";
const IDENTITY:&str="installation.identity";
const GEN_PREFIX:&str="generation-";
struct SelectionRoot{dir:PathBuf,_receipt:Vec<File>,_chain:Vec<File>,_identity:File,_control:File,volume:u32}
impl SelectionRoot{
    fn open(receipt:&Path,tag:&[u8;32],initialize:bool)->Result<Self>{
        if *tag==[0;32]{return Err(StoreError::Corrupt);}
        let (receipt_chain,volume)=directory_chain(receipt)?;
        let dir=receipt.join(POLICY_DIR);
        if absent(&dir)?{
            if !initialize{return Err(StoreError::RecoveryRequired);}
            super::windows_acl::create_private_directory(&dir)?;
            let (_chain,actual)=directory_chain(&dir)?;
            if actual!=volume{return Err(StoreError::UntrustedDirectory);}
            let mut f=file(&dir.join(IDENTITY),true,true,volume)?;
            f.write_all(tag)?;f.sync_all()?;drop(f);
            let f=file(&dir.join(CONTROL),true,true,volume)?;
            f.sync_all()?;drop(f);
        }else if initialize&&absent(&dir.join(CONTROL))?{
            // The control file is made last: without it the first start was cut
            // before any agreement could exist. Only the tag may stand here.
            for entry in std::fs::read_dir(&dir)?{if entry?.file_name()!=IDENTITY{return Err(StoreError::RecoveryRequired);}}
            let p=dir.join(IDENTITY);
            if !absent(&p)?{drop(file(&p,false,true,volume)?);std::fs::remove_file(&p)?;}
            let mut f=file(&p,true,true,volume)?;
            f.write_all(tag)?;f.sync_all()?;drop(f);
            let f=file(&dir.join(CONTROL),true,true,volume)?;
            f.sync_all()?;drop(f);
        }
        let (chain,actual)=directory_chain(&dir)?;
        if actual!=volume{return Err(StoreError::UntrustedDirectory);}
        let mut identity=pin_read_only_file(&dir.join(IDENTITY),volume)?;
        let mut bytes=Vec::new();(&mut identity).take(33).read_to_end(&mut bytes)?;
        if bytes.as_slice()!=tag{return Err(StoreError::Corrupt);}
        let control=file(&dir.join(CONTROL),false,true,volume)?;
        Ok(Self{dir,_receipt:receipt_chain,_chain:chain,_identity:identity,_control:control,volume})
    }
    fn path(&self,n:u64)->PathBuf{self.dir.join(format!("{GEN_PREFIX}{n:020}"))}
    fn latest(&self)->Result<u64>{
        // No fallback to an older grant. Any unknown entry, missing number
        // or partial newest generation is a reconciliation fence.
        let mut count=0u64;let mut largest=0u64;
        for entry in std::fs::read_dir(&self.dir)?{
            let entry=entry?;let name=entry.file_name();let s=name.to_str().ok_or(StoreError::Corrupt)?;
            if s==IDENTITY||s==CONTROL{continue;}
            let suffix=s.strip_prefix(GEN_PREFIX).ok_or(StoreError::Corrupt)?;
            let n=suffix.parse::<u64>().map_err(|_|StoreError::Corrupt)?;
            if n==0||suffix.len()!=20||format!("{n:020}")!=suffix||!entry.file_type()?.is_dir(){return Err(StoreError::Corrupt);}
            count=count.checked_add(1).ok_or(StoreError::Corrupt)?;largest=largest.max(n);
        }
        if count!=largest{return Err(StoreError::RecoveryRequired);}
        Ok(largest)
    }
    /// The newest generation with a sealed record. One that was cut before that
    /// is no grant and can not become one: a generation is only ever written
    /// into an empty folder, under the control lock held here.
    fn latest_whole(&self,mut n:u64)->Result<u64>{
        while n>0{
            directory_chain(&self.path(n))?;
            if !absent(&self.path(n).join("enrollment.sealed"))?{break;}
            n-=1;
        }
        Ok(n)
    }
    fn generation(&self,n:u64)->Result<ConsentRoot>{
        if n==0{return Err(StoreError::RecoveryRequired);}
        let path=self.path(n);let (chain,volume)=directory_chain(&path)?;
        if volume!=self.volume{return Err(StoreError::UntrustedDirectory);}
        ConsentRoot::open(&path,vec![chain])
    }
}
/// Explicit initialization or reauthorization on the original receipt root.
/// Reauthorization requires a stopped, complete, unlocked prior generation;
/// caller independently proves the original ledger is terminal and current
/// enrollment valid. Control lock serializes creation, stop and selection.
pub fn create_installation_consent(receipt:&Path,tag:&[u8;32],record:&[u8],
    reauthorize:bool)->Result<()>{
    let root=SelectionRoot::open(receipt,tag,!reauthorize)?;
    let n=root.latest()?;
    let whole=root.latest_whole(n)?;
    let prior=if reauthorize&&whole!=0{
        let prior=root.generation(whole)?;
        if prior.stop_clear(){return Err(StoreError::RecoveryRequired);}
        // A durable stop must exist, not merely a failed read.
        let _stop=pin_read_only_file(&prior.dir.join(STOP),prior.volume)?;
        let vault=CredentialVault::reopen(&prior.dir,tag)?;
        let _record=vault.read_existing()?;
        Some((prior,vault,_stop))
    }else{
        if whole!=0{return Err(StoreError::Exists);}None
    };
    let next=n.checked_add(1).ok_or(StoreError::Corrupt)?;
    let path=root.path(next);
    super::windows_acl::create_private_directory(&path)?;
    let result=root.generation(next)?.create(tag,record);
    drop(prior);result
}
pub fn read_installation_consent<T>(receipt:&Path,tag:&[u8;32],
    decode:impl FnOnce(&[u8])->Option<T>)->Result<(ProtectedConsent,T)>{
    let root=SelectionRoot::open(receipt,tag,false)?;
    let (mut guard,value)=root.generation(root.latest()?)?.read(tag,decode)?;
    // Retain the immutable identity pin for the running generation; drop
    // the short selector lock so the independent stop can still enter.
    guard._installation_identity=Some(root._identity);
    Ok((guard,value))
}
/// Offline stop: only the original private receipt path and matching local
/// installation tag are required. No image, ledger, bearer or network.
pub fn stop_installation_consent(receipt:&Path,tag:&[u8;32])->Result<()>{
    let root=SelectionRoot::open(receipt,tag,false)?;
    root.generation(root.latest()?)?.stop()
}

impl ConsentRoot{
    fn open(dir:&Path,roots:Vec<Vec<File>>)->Result<Self>{
        let (_chain,volume)=directory_chain(dir)?;
        Ok(Self{dir:dir.to_owned(),_roots:roots,volume})
    }
    // Unknown, present, inaccessible, malformed or reparse stop marker all
    // deny. Never remove this marker and never interpret its contents as a
    // grant. The independent stop command need not acquire the vault lock.
    fn stop_clear(&self)->bool{
        matches!(absent(&self.dir.join(STOP)),Ok(true))
    }
    fn stop(&self)->Result<()>{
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
    fn create(self,tag:&[u8;32],record:&[u8])->Result<()>{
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
    fn read<T>(self,tag:&[u8;32],decode:impl FnOnce(&[u8])->Option<T>)->Result<(ProtectedConsent,T)>{
        if !self.stop_clear(){return Err(StoreError::RecoveryRequired);}
        let vault=CredentialVault::reopen(&self.dir,tag)?;
        let record=vault.read_existing()?;
        if record.bytes().len()>4096{return Err(StoreError::Corrupt);}
        let value=decode(record.bytes()).ok_or(StoreError::Corrupt)?;
        let sealed=pin_read_only_file(&self.dir.join("enrollment.sealed"),self.volume)?;
        if !self.stop_clear(){return Err(StoreError::RecoveryRequired);}
        Ok((ProtectedConsent{root:self,_vault:vault,_sealed:sealed,_installation_identity:None},value))
    }
}
impl ProtectedConsent{
    pub fn stop_clear(&self)->bool{self.root.stop_clear()}
    /// Original verified generation only; notification is a cancellation hint, never authority.
    pub fn stop_directory(&self)->&Path{&self.root.dir}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn canonical_generation_stop_and_reauthorize(){
        let dir=std::env::temp_dir().join(format!("aegis-owner-canonical-{}",std::process::id()));
        super::super::windows_acl::create_test_directory(&dir,false);
        let tag=[43;32];let wrong=[44;32];
        assert!(stop_installation_consent(&dir,&tag).is_err());
        create_installation_consent(&dir,&tag,b"first",false).unwrap();
        let (guard,value)=read_installation_consent(&dir,&tag,|v|Some(v.to_vec())).unwrap();
        assert_eq!(value,b"first");
        assert!(create_installation_consent(&dir,&tag,b"duplicate",false).is_err());
        assert!(create_installation_consent(&dir,&tag,b"early",true).is_err());
        assert!(stop_installation_consent(&dir,&wrong).is_err());
        assert!(guard.stop_clear());
        stop_installation_consent(&dir,&tag).unwrap();
        assert!(!guard.stop_clear());
        assert!(create_installation_consent(&dir,&tag,b"still locked",true).is_err());
        drop(guard);
        assert!(read_installation_consent(&dir,&tag,|_|Some(())).is_err());
        create_installation_consent(&dir,&tag,b"second",true).unwrap();
        let (guard,value)=read_installation_consent(&dir,&tag,|v|Some(v.to_vec())).unwrap();
        assert_eq!(value,b"second");assert!(guard.stop_clear());
        assert!(dir.join(POLICY_DIR).join(format!("{GEN_PREFIX}{:020}",1)).join(STOP).is_file());
        stop_installation_consent(&dir,&tag).unwrap();assert!(!guard.stop_clear());drop(guard);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]fn incomplete_newest_generation_never_falls_back_and_never_blocks(){
        let dir=std::env::temp_dir().join(format!("aegis-owner-incomplete-{}",std::process::id()));
        super::super::windows_acl::create_test_directory(&dir,false);
        let tag=[45;32];
        create_installation_consent(&dir,&tag,b"first",false).unwrap();
        stop_installation_consent(&dir,&tag).unwrap();
        let root=SelectionRoot::open(&dir,&tag,false).unwrap();
        super::super::windows_acl::create_private_directory(&root.path(2)).unwrap();
        drop(root);
        assert!(read_installation_consent(&dir,&tag,|_|Some(())).is_err());
        assert!(create_installation_consent(&dir,&tag,b"retry",false).is_err());
        // What the host does at the next Start: stop what is there, agree anew.
        stop_installation_consent(&dir,&tag).unwrap();
        create_installation_consent(&dir,&tag,b"third",true).unwrap();
        let (guard,value)=read_installation_consent(&dir,&tag,|v|Some(v.to_vec())).unwrap();
        assert_eq!(value,b"third");drop(guard);
        assert!(dir.join(POLICY_DIR).join(format!("{GEN_PREFIX}{:020}",3)).is_dir(),"the cut number is not used again");
        // The last whole one still counts: not stopped, no new one, also over a cut one.
        let root=SelectionRoot::open(&dir,&tag,false).unwrap();
        super::super::windows_acl::create_private_directory(&root.path(4)).unwrap();drop(root);
        assert!(create_installation_consent(&dir,&tag,b"early",true).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]fn a_first_start_that_was_cut_can_be_repeated(){
        let dir=std::env::temp_dir().join(format!("aegis-owner-first-{}",std::process::id()));
        super::super::windows_acl::create_test_directory(&dir,false);
        let tag=[46;32];let policy=dir.join(POLICY_DIR);
        super::super::windows_acl::create_private_directory(&policy).unwrap();
        std::fs::write(policy.join(IDENTITY),b"torn").unwrap();
        assert!(stop_installation_consent(&dir,&tag).is_err());
        create_installation_consent(&dir,&tag,b"first",false).unwrap();
        stop_installation_consent(&dir,&tag).unwrap();
        // Something unknown in it: hands off.
        std::fs::remove_file(policy.join(CONTROL)).unwrap();
        assert!(create_installation_consent(&dir,&tag,b"again",false).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        // A first generation cut before its record: the first start again.
        super::super::windows_acl::create_test_directory(&dir,false);
        create_installation_consent(&dir,&tag,b"x",false).unwrap();
        std::fs::remove_file(policy.join(format!("{GEN_PREFIX}{:020}",1)).join("enrollment.sealed")).unwrap();
        assert!(read_installation_consent(&dir,&tag,|_|Some(())).is_err());
        stop_installation_consent(&dir,&tag).unwrap();
        create_installation_consent(&dir,&tag,b"second",true).unwrap();
        assert!(read_installation_consent(&dir,&tag,|_|Some(())).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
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
