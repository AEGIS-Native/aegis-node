//! Durable, exclusive local state for the existing DeviceWindow.
//! Trusted private Unix directory; no credentials or executable data stored.
//! Atomic snapshot, not a distributed authority or tamper-proof ledger.
use super::*;
use super::day::{self,DayLedger,DayOutcome};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf}};
use std::os::unix::fs::{OpenOptionsExt,PermissionsExt};
use crate::admission::{CPU_TIME_US_V1,ProfiledBudget,ProfiledResources};
pub use super::snapshot::StoreError;
/// Bounded diagnostic: never expose raw paths, file contents or credentials.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum LedgerOpenFailure{Busy,BusySelf,Missing,Decode,Profile,Unsafe,Io,IoPermission,IoUnsupported,IoInterrupted,IoInvalid,IoNoLocks,IoBadFd,Other}
impl LedgerOpenFailure{
    pub fn from_store(e:&StoreError)->Self{match e{
        StoreError::Locked=>Self::Busy,StoreError::Missing=>Self::Missing,
        StoreError::Corrupt=>Self::Decode,StoreError::UntrustedDirectory=>Self::Unsafe,
        StoreError::Io(e)=>Self::io_class(e),_=>Self::Other}}
    fn io_class(e:&std::io::Error)->Self{
        use std::io::ErrorKind::*;
        #[cfg(any(target_os="linux",target_os="android"))]
        match e.raw_os_error(){
            Some(37)=>return Self::IoNoLocks, // ENOLCK
            Some(9)=>return Self::IoBadFd, // EBADF
            Some(38|95)=>return Self::IoUnsupported, // ENOSYS/EOPNOTSUPP
            _=>{}
        }
        match e.kind(){PermissionDenied=>Self::IoPermission,Unsupported=>Self::IoUnsupported,
            Interrupted=>Self::IoInterrupted,InvalidInput|InvalidData=>Self::IoInvalid,_=>Self::Io}
    }
}
#[cfg(any(test,not(any(target_os="linux",target_os="android"))))]
fn lock_error(e:std::fs::TryLockError)->StoreError{
    match e{std::fs::TryLockError::WouldBlock=>StoreError::Locked,
        std::fs::TryLockError::Error(e)=>StoreError::Io(e)}
}
// Rust's initial File::try_lock implementation excluded Android
// (rust-lang/rust#148325). Use the same native advisory flock primitive
// on Linux and Android, independent of the compiler's target allowlist.
// Linux/Bionic sys/file.h defines LOCK_EX=2, LOCK_NB=4, LOCK_UN=8.
// The root core is dependency-free; no alternate lock protocol or crate.
#[cfg(any(target_os="linux",target_os="android"))]
mod native_flock{
    use std::{ffi::c_int,fs::File,io,os::fd::AsRawFd};
    const LOCK_EX:c_int=2;
    const LOCK_NB:c_int=4;
    const LOCK_UN:c_int=8;
    extern "C"{fn flock(fd:c_int,operation:c_int)->c_int;fn geteuid()->u32;}
    pub(super) fn uid()->u32{unsafe{geteuid()}}
    fn call(f:&File,op:c_int)->io::Result<()>{
        // SAFETY: File owns the descriptor throughout this synchronous call.
        // No pointer or descriptor ownership is passed to C.
        if unsafe{flock(f.as_raw_fd(),op)}==0{Ok(())}
        else{Err(io::Error::last_os_error())}
    }
    pub(super) fn try_exclusive(f:&File)->super::Result<()>{
        call(f,LOCK_EX|LOCK_NB).map_err(|e|{
            if e.kind()==io::ErrorKind::WouldBlock{super::StoreError::Locked}
            else{super::StoreError::Io(e)}
        })
    }
    pub(super) fn unlock(f:&File)->io::Result<()>{call(f,LOCK_UN)}
}
fn try_exclusive(f:&File)->Result<()>{
    #[cfg(any(target_os="linux",target_os="android"))]
    {native_flock::try_exclusive(f)}
    #[cfg(not(any(target_os="linux",target_os="android")))]
    {f.try_lock().map_err(lock_error)}
}
fn release_exclusive(f:&File)->std::io::Result<()>{
    #[cfg(any(target_os="linux",target_os="android"))]
    {native_flock::unlock(f)}
    #[cfg(not(any(target_os="linux",target_os="android")))]
    {f.unlock()}
}
// Positive self-holder evidence only, on actual contention. Never scan
// other processes or expose fd numbers, paths, contents, or PIDs to UI.
// Unavailable procfs, races, or other holder => unknown, not "external".
#[cfg(any(target_os="linux",target_os="android"))]
fn own_flock_record(raw:&str,pid:u32)->bool{
    raw.lines().any(|line|{
        let mut fields=line.split_whitespace();
        fields.next()==Some("lock:")&&fields.next().is_some()&&fields.next()==Some("FLOCK")&&
            fields.next()==Some("ADVISORY")&&fields.next()==Some("WRITE")&&
            fields.next().and_then(|s|s.parse::<u32>().ok())==Some(pid)
    })
}
#[cfg(any(target_os="linux",target_os="android"))]
fn self_holds_lock(f:&File)->bool{
    use std::os::unix::fs::MetadataExt;
    let Ok(target)=f.metadata()else{return false;};
    let Ok(entries)=fs::read_dir("/proc/self/fdinfo")else{return false;};
    let same=|m:&fs::Metadata|m.dev()==target.dev()&&m.ino()==target.ino();
    for entry in entries.take(256).flatten(){
        let name=entry.file_name();let Some(name)=name.to_str()else{continue;};
        if name.is_empty()||!name.bytes().all(|b|b.is_ascii_digit()){continue;}
        let fd=Path::new("/proc/self/fd").join(name);
        if !fs::metadata(&fd).ok().is_some_and(|m|same(&m)){continue;}
        let mut raw=String::new();
        if File::open(entry.path()).and_then(|f|f.take(4096).read_to_string(&mut raw)).is_ok()&&
            fs::metadata(&fd).ok().is_some_and(|m|same(&m))&&own_flock_record(&raw,std::process::id()){return true;}
    }
    false
}
#[cfg(not(any(target_os="linux",target_os="android")))]
fn self_holds_lock(_: &File)->bool{false}

use super::snapshot::{Result,corrupt,encode,decode,MAX_BYTES};
#[cfg(test)]
use super::snapshot::{MAGIC,HOLD_MAGIC,CPU_MAGIC};
pub use super::return_journal::{ArtifactUse,CpuUsageClaim,CpuUsageEvidence,NodeExecutionProof,valid_artifact_uses};

fn private_regular(path:&Path)->Result<bool>{
    match fs::symlink_metadata(path){
        Ok(m) if m.file_type().is_file()&&m.permissions().mode()&0o077==0=>Ok(true),
        Ok(_)=>Err(StoreError::UntrustedDirectory),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(e)=>Err(e.into())
    }
}
/// An acquired exclusive file lock, never exposed or cloned in production.
struct DeviceLock(File);
impl Drop for DeviceLock {
    fn drop(&mut self){
        // On Unix flock belongs to the open file description. Even with
        // close-on-exec, a concurrent fork can retain that description until
        // exec. Explicitly release at the end of the owner's lifetime rather
        // than waiting for all transient descriptors to close.
        // On failure the File still closes; never unlink the lock inode.
        let _=release_exclusive(&self.0);
    }
}
/// Store directory must already exist, be private and be controlled exclusively
/// by the trusted local supervisor. A lock is held until this value drops.
pub struct DurableDevice {
    dir:PathBuf,_lock:DeviceLock,window:DeviceWindow,poisoned:bool,recovering:bool,
    cpu:bool,cpu_usage:BTreeMap<String,u64>,
}
impl DurableDevice {
    fn lock(dir:&Path,fresh:bool,detail:&mut LedgerOpenFailure)->Result<DeviceLock>{
        let m=fs::symlink_metadata(dir)?;
        if !m.file_type().is_dir()||m.permissions().mode()&0o077!=0{return Err(StoreError::UntrustedDirectory)}
        let path=dir.join("device.lock");let exists=private_regular(&path)?;
        if fresh && (exists||private_regular(&dir.join("device.state"))?||private_regular(&dir.join("device.next"))?){return Err(StoreError::Exists)}
        if !fresh&&!exists{return Err(StoreError::Missing)}
        let f=OpenOptions::new().read(true).write(true).create_new(fresh).mode(0o600).open(&path)?;
        if let Err(e)=try_exclusive(&f){
            if matches!(&e,StoreError::Locked)&&self_holds_lock(&f){*detail=LedgerOpenFailure::BusySelf;}
            return Err(e);
        }
        let lock=DeviceLock(f);
        // Reject an opener that had the old inode before a stopped-owner
        // marker archive renamed it. A new ledger must use its own lock.
        use std::os::unix::fs::MetadataExt;
        let pinned=lock.0.metadata()?;let named=fs::symlink_metadata(&path)?;
        if !named.is_file()||named.dev()!=pinned.dev()||named.ino()!=pinned.ino(){
            return Err(StoreError::UntrustedDirectory);
        }
        // Persistent initialization marker: even a lost snapshot cannot be
        // mistaken for a fresh allocation. Never unlink this lock inode.
        if fresh{lock.0.sync_all()?;File::open(dir)?.sync_all()?}
        Ok(lock)
    }
    pub fn create(dir:&Path,window:DeviceWindow)->Result<Self>{
        Self::create_inner(dir,window,false)
    }
    fn create_inner(dir:&Path,window:DeviceWindow,cpu:bool)->Result<Self>{
        let lock=Self::lock(dir,true,&mut LedgerOpenFailure::Other)?;
        // A fresh allocation may only be created by the authenticated adapter,
        // never as recovery or after a denied/uncertain previous allocation.
        if !window.leases.is_empty()||window.claim_hold.is_some()||window.last_now_ms!=window.starts_at_ms{return corrupt()}
        let mut s=Self{dir:dir.into(),_lock:lock,window,poisoned:false,recovering:false,cpu,cpu_usage:BTreeMap::new()};s.persist()?;Ok(s)
    }
    pub fn open(dir:&Path)->Result<Self>{
        Self::open_inner(dir,false)
    }
    fn open_inner(dir:&Path,expected_cpu:bool)->Result<Self>{
        Self::open_classified(dir,expected_cpu,&mut LedgerOpenFailure::Other)
    }
    fn open_classified(dir:&Path,expected_cpu:bool,detail:&mut LedgerOpenFailure)->Result<Self>{
        let lock=Self::lock(dir,false,detail)?;let path=dir.join("device.state");
        if !private_regular(&path)?{return Err(StoreError::Missing)}
        let mut bytes=Vec::new();File::open(path)?.take((MAX_BYTES+1) as u64).read_to_end(&mut bytes)?;
        let (window,cpu,cpu_usage)=decode(&bytes)?;
        if cpu!=expected_cpu{*detail=LedgerOpenFailure::Profile;return corrupt();}
        // An abandoned next file was never the published snapshot. Never
        // use it as a fallback for missing/corrupt committed state.
        let next=dir.join("device.next");
        if private_regular(&next)?{fs::remove_file(next)?;File::open(dir)?.sync_all()?}
        let recovering=window.leases.values().any(|c|c.active.is_some());
        Ok(Self{dir:dir.into(),_lock:lock,window,poisoned:false,recovering,cpu,cpu_usage})
    }
    fn persist(&mut self)->Result<()>{
        let result=(||{
            let bytes=encode(&self.window,self.cpu,&self.cpu_usage)?;let next=self.dir.join("device.next");
            let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&next)?;
            f.write_all(&bytes)?;f.sync_all()?;
            fs::rename(next,self.dir.join("device.state"))?;
            File::open(&self.dir)?.sync_all()?;Ok(())
        })();
        if result.is_err(){self.poisoned=true}result
    }
    fn ready(&self)->Result<()>{
        if self.poisoned{return Err(StoreError::Poisoned)}
        if self.recovering{return Err(StoreError::RecoveryRequired)}Ok(())
    }
    fn commit<T>(&mut self,r:std::result::Result<T,DeviceDeny>)->Result<T>{
        // Persist even denied transitions: clock and conservative samples can
        // narrow on denial. Failed persistence never returns launch permission.
        self.persist()?;r.map_err(StoreError::Device)
    }
    pub fn pending_claim(&self)->Option<&ClaimHold>{self.window.pending_claim()}
    pub fn hold_claim(&mut self,h:ClaimHold,observed:Resources,now:u64)->Result<()>{
        self.ready()?;let r=self.window.hold_claim(h,observed,now);self.commit(r)
    }
    pub fn release_proven_unstarted_claim(&mut self,key:&str,now:u64)->Result<()>{
        self.ready()?;let r=self.window.release_proven_unstarted_claim(key,now);self.commit(r)
    }
    pub fn begin_held_claim(&mut self,key:&str,a:Attempt,cap:Budget,o:&MissionOffer,g:&AdmissionGrant,observed:Resources,now:u64)->Result<()>{
        self.ready()?;let r=self.window.begin_held_claim(key,a,cap,o,g,observed,now);self.commit(r)
    }
    pub fn node_id(&self)->&str{self.window.node_id()}
    pub fn remaining(&self)->Budget{self.window.remaining()}
    /// Advisory selection under the existing device lock. A poisoned or
    /// unreconciled device cannot establish available capacity.
    pub fn preview_budget(&self,observed:Resources,now:u64)->Result<Budget>{
        self.ready()?;
        self.window.preview_budget(observed,now).map_err(StoreError::Device)
    }
    /// Read-only preflight for a NEW lease, under the existing exclusive
    /// device lock. Tombstones count against the window limit; never free
    /// them by retry or revoke. This is not an admission or reservation.
    pub fn new_lease_slots(&self,now:u64)->Result<usize>{
        self.ready()?;
        if now<self.window.last_now_ms||now<self.window.starts_at_ms{return Err(StoreError::Device(DeviceDeny::ClockRegression));}
        if now>=self.window.expires_at_ms{return Err(StoreError::Device(DeviceDeny::WindowExpired));}
        if self.window.pending_claim().is_some(){return Ok(0);}
        Ok(self.window.max_leases.saturating_sub(self.window.lease_count()))
    }
    pub fn expires_at_ms(&self)->u64{self.window.expires_at_ms}
    pub fn phase(&self,lease:&str)->Option<Phase>{self.window.phase(lease)}
    /// True for the exact attempt this device already began and provably stopped; survives restart.
    pub fn interrupted_attempt(&self,a:&Attempt)->bool{self.window.interrupted_attempt(a)}
    /// Read the exact persisted result after a crash before publication.
    /// Never invent a fresh outcome or allow an expired/revoked grant here;
    /// the authenticated adapter must re-check the Hub before any submission.
    pub fn candidate(&self,lease:&str)->Result<Option<Candidate>>{
        self.ready()?;
        Ok(self.window.leases.get(lease).and_then(|c|c.candidate.clone()))
    }

    /// Recover only the canonical private spool of the exact persisted
    /// candidate. No path from an event, worker or remote response is used.
    fn return_path(&self,c:&Candidate)->Result<PathBuf>{
        Ok(self.dir.join(super::return_journal::return_name(c)?))
    }
    /// Read-only lookup of the already published send intent. No grant is
    /// created or renewed, no files are created, and no network is used.
    /// Missing intent means UNKNOWN; missing spool beside a journal fails
    /// closed. Connect independently verifies the journal and content hash.
    pub fn recovery_path(&self,c:&Candidate)->Result<Option<PathBuf>>{
        self.ready()?;
        if self.candidate(&c.attempt.scope.lease)?.as_ref()!=Some(c){return Err(StoreError::ReturnDenied)}
        let path=self.return_path(c)?;
        use std::os::unix::fs::MetadataExt;
        let uid=fs::metadata(&self.dir)?.uid();
        let present=|p:&Path,linked:bool|->Result<bool>{
            match fs::symlink_metadata(p){
                Ok(m) if m.is_file()&&m.uid()==uid&&m.mode()&0o077==0&&(linked||m.nlink()==1)=>Ok(true),
                Ok(_)=>Err(StoreError::ReturnDenied),
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
                Err(e)=>Err(e.into()),
            }
        };
        let mut i=path.as_os_str().to_os_string();i.push(".intent");
        let mut r=path.as_os_str().to_os_string();r.push(".receipt");
        let spool=present(&path,false)?;
        let intent=present(Path::new(&i),true)?;
        let receipt=present(Path::new(&r),true)?;
        match (spool,intent,receipt){
            (true,true,_)=>Ok(Some(path)),
            (_,false,false)=>Ok(None),
            _=>Err(StoreError::RecoveryRequired),
        }
    }

    /// Publish a single private, immutable Connect candidate for this persisted
    /// attempt. The trusted adapter verifies SHA256 over the normalized bytes
    /// before calling; Connect hashes again before any network mutation.
    /// The same device lock serializes publication; never use a second path
    /// or fresh retry key to recover an uncertain submission.
    pub fn spool_return(&self,binding:&crate::hub_binding::HubBinding,grant:&AdmissionGrant,
        origin:&str,handle:&str,retry_key:&str,content:&str,verified_digest:[u8;32],
        now:u64,max_age_ms:u64)->Result<PathBuf>{
        self.spool_return_with_uses(binding,grant,origin,handle,retry_key,content,verified_digest,now,max_age_ms,&[])
    }
    /// Host validates the declared refs against its verified inputs. Hub
    /// remains the authority for revision existence and visibility.
    pub fn spool_return_with_uses(&self,binding:&crate::hub_binding::HubBinding,grant:&AdmissionGrant,
        origin:&str,handle:&str,retry_key:&str,content:&str,verified_digest:[u8;32],
        now:u64,max_age_ms:u64,uses:&[ArtifactUse])->Result<PathBuf>{
        self.spool_return_inner(binding,grant,origin,handle,retry_key,content,verified_digest,now,max_age_ms,uses,None)
    }
    fn spool_return_inner(&self,binding:&crate::hub_binding::HubBinding,grant:&AdmissionGrant,
        origin:&str,handle:&str,retry_key:&str,content:&str,verified_digest:[u8;32],
        now:u64,max_age_ms:u64,uses:&[ArtifactUse],proof:Option<&NodeExecutionProof>)->Result<PathBuf>{
        if !valid_artifact_uses(uses){return Err(StoreError::ReturnDenied)}
        self.ready()?;
        // A completed candidate is not a new device authorization. Check the
        // device window and monotonic persisted clock as well as the lease.
        if now<self.window.last_now_ms||now>=self.window.expires_at_ms{return Err(StoreError::ReturnDenied)}
        let c=self.candidate(&binding.lease_id)?.ok_or(StoreError::Missing)?;
        binding.prepare_return(&c,grant,verified_digest,now,max_age_ms)
            .map_err(|_|StoreError::ReturnDenied)?;
        if let Some(p)=proof{
            super::return_journal::check_proof(p,&c,if self.cpu{self.cpu_usage.get(&c.attempt.scope.lease).copied()}else{None},self.cpu,now)?;
        }
        let bytes=super::return_journal::encode_return(binding,origin,handle,retry_key,content,
            verified_digest,self.cpu,uses,proof)?;
        let path=self.return_path(&c)?;
        let next=path.with_extension("next");
        // Same-UID owner runtime is trusted, not a hostile-code sandbox.
        // Refuse hardlinks, other owners, symlinks and non-private files.
        use std::os::unix::fs::MetadataExt;
        let dir_uid=fs::metadata(&self.dir)?.uid();
        let exact_private=|p:&Path|->Result<Option<File>>{
            if !private_regular(p)?{return Ok(None)}
            let f=File::open(p)?;
            let m=f.metadata()?;
            if !m.is_file()||m.uid()!=dir_uid||m.nlink()!=1||m.permissions().mode()&0o077!=0{
                return Err(StoreError::ReturnDenied)
            }
            let mut old=Vec::new();(&f).take(262145).read_to_end(&mut old)?;
            if old!=bytes.as_bytes(){return Err(StoreError::ReturnDenied)}
            Ok(Some(f))
        };
        // Existing canonical bytes are immutable, including original key.
        if exact_private(&path)?.is_some(){
            File::open(&self.dir)?.sync_all()?;return Ok(path)
        }
        // A missing candidate alongside an existing journal is uncertain.
        // Never recreate it or create a new retry identity in that case.
        for suffix in [".intent",".receipt"]{
            let mut marker=path.as_os_str().to_os_string();marker.push(suffix);
            match fs::symlink_metadata(PathBuf::from(marker)){
                Ok(_)=>return Err(StoreError::ReturnDenied),
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        // A crash before publication may leave the complete temp file.
        // Recover only the exact same bytes, after fresh authorization.
        // Partial/different files are held for explicit recovery, not reset.
        if let Some(f)=exact_private(&next)?{f.sync_all()?;drop(f);}
        else{
            let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&next)?;
            f.write_all(bytes.as_bytes())?;f.sync_all()?;drop(f);
        }
        // The only writer is this device's exclusive store lock. Connect
        // never writes the candidate itself, only its intent and receipt.
        fs::rename(&next,&path)?;File::open(&self.dir)?.sync_all()?;Ok(path)
    }

    /// Trusted runtime composition for a FIRST submission. The adapter must
    /// obtain the current authenticated Hub binding and independent owner
    /// grant from their existing authorities, not from the candidate file.
    /// The device lock remains held through the bounded transport call.
    /// Its return value is transport evidence only, never contribution credit.
    /// Existing intent/receipt requires read-only Connect reconciliation.
    pub fn dispatch_return<T,F,S>(&self,lease_id:&str,origin:&str,handle:&str,retry_key:&str,
        content:&str,verified_digest:[u8;32],max_age_ms:u64,refresh:F,send:S)->Result<T>
        where F:FnMut(&Candidate)->Option<(crate::hub_binding::HubBinding,AdmissionGrant,u64)>,
              S:FnOnce(&Path)->T {
        self.dispatch_return_with_uses(lease_id,origin,handle,retry_key,content,verified_digest,max_age_ms,&[],refresh,send)
    }
    pub fn dispatch_return_with_uses<T,F,S>(&self,lease_id:&str,origin:&str,handle:&str,retry_key:&str,
        content:&str,verified_digest:[u8;32],max_age_ms:u64,uses:&[ArtifactUse],refresh:F,send:S)->Result<T>
        where F:FnMut(&Candidate)->Option<(crate::hub_binding::HubBinding,AdmissionGrant,u64)>,
              S:FnOnce(&Path)->T {
        self.dispatch_return_inner(lease_id,origin,handle,retry_key,content,verified_digest,max_age_ms,uses,refresh,
            |_,_,_,_|Ok(None),send).map(|(reply,_)|reply)
    }
    /// R4 V2: sign only after the first fresh authority check, under the
    /// existing device lock. No absent-proof fallback or new retry path.
    pub fn dispatch_return_verified<T,F,P,S>(&self,lease_id:&str,origin:&str,handle:&str,retry_key:&str,
        content:&str,verified_digest:[u8;32],max_age_ms:u64,uses:&[ArtifactUse],refresh:F,sign:P,send:S)->Result<(T,NodeExecutionProof)>
        where F:FnMut(&Candidate)->Option<(crate::hub_binding::HubBinding,AdmissionGrant,u64)>,
              P:FnOnce(&crate::hub_binding::HubBinding,&AdmissionGrant,&Candidate,u64)->Option<NodeExecutionProof>,
              S:FnOnce(&Path)->T {
        let (reply,proof)=self.dispatch_return_inner(lease_id,origin,handle,retry_key,content,verified_digest,max_age_ms,uses,refresh,
            |b,g,c,at|sign(b,g,c,at).map(Some).ok_or(StoreError::ReturnDenied),send)?;
        Ok((reply,proof.ok_or(StoreError::ReturnDenied)?))
    }
    fn dispatch_return_inner<T,F,P,S>(&self,lease_id:&str,origin:&str,handle:&str,retry_key:&str,
        content:&str,verified_digest:[u8;32],max_age_ms:u64,uses:&[ArtifactUse],mut refresh:F,sign:P,send:S)->Result<(T,Option<NodeExecutionProof>)>
        where F:FnMut(&Candidate)->Option<(crate::hub_binding::HubBinding,AdmissionGrant,u64)>,
              P:FnOnce(&crate::hub_binding::HubBinding,&AdmissionGrant,&Candidate,u64)->Result<Option<NodeExecutionProof>>,
              S:FnOnce(&Path)->T {
        self.ready()?;
        let candidate=self.candidate(lease_id)?.ok_or(StoreError::Missing)?;
        let (binding,grant,now)=refresh(&candidate).ok_or(StoreError::ReturnDenied)?;
        if binding.lease_id!=lease_id{return Err(StoreError::ReturnDenied)}
        binding.prepare_return(&candidate,&grant,verified_digest,now,max_age_ms).map_err(|_|StoreError::ReturnDenied)?;
        let proof=sign(&binding,&grant,&candidate,now)?;
        let path=self.spool_return_inner(&binding,&grant,origin,handle,retry_key,content,verified_digest,now,max_age_ms,uses,proof.as_ref())?;
        // Storage may have blocked. Re-read both authorizations after fsync;
        // never let the persisted local_allowed flag stand in for consent.
        let (latest,current,at)=refresh(&candidate).ok_or(StoreError::ReturnDenied)?;
        if latest.lease_id!=lease_id||at<now||at<self.window.last_now_ms||at>=self.window.expires_at_ms{
            return Err(StoreError::ReturnDenied)
        }
        latest.prepare_return(&candidate,&current,verified_digest,at,max_age_ms)
            .map_err(|_|StoreError::ReturnDenied)?;
        if proof.as_ref().is_some_and(|p|!p.valid_for(&candidate,at)){return Err(StoreError::ReturnDenied);}
        for suffix in [".intent",".receipt"]{
            let mut marker=path.as_os_str().to_os_string();marker.push(suffix);
            match fs::symlink_metadata(PathBuf::from(marker)){
                Ok(_)=>return Err(StoreError::RecoveryRequired),
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        // This callback is the trusted, bounded Connect transport. It may
        // return uncertainty; never automatically call it again. Connect's
        // exclusive journal remains the final concurrent-send fence.
        Ok((send(&path),proof))
    }

    /// Boolean safety fence: inspect the same active attempts without
    /// allocating a vector or cloning attempt identities. Stop at the first.
    pub fn has_unresolved(&self)->bool{
        self.window.leases.values().any(|c|c.active.is_some())
    }
    pub fn unresolved(&self)->Vec<Attempt>{
        self.window.leases.values().filter_map(|c|c.active.clone()).collect()
    }
    pub fn register(&mut self,scope:Scope,cap:Budget,now:u64)->Result<()>{
        self.ready()?;let r=self.window.register(scope,cap,now);self.commit(r)
    }
    pub fn begin(&mut self,a:Attempt,o:&MissionOffer,g:&AdmissionGrant,r:Resources,now:u64)->Result<()>{
        self.ready()?;let result=self.window.begin(a,o,g,r,now);self.commit(result)
    }
    pub fn finish(&mut self,a:&Attempt,digest:[u8;32],now:u64)->Result<Candidate>{
        self.ready()?;let r=self.window.finish(a,digest,now);self.commit(r)
    }
    /// A REVISE verdict returned for the candidate this lease submitted: the same lease may run one more attempt (id last+1, charged as any attempt).
    /// Persisted like finish; refused while any attempt is unresolved (RecoveryRequired).
    pub fn reopen_for_revision(&mut self,c:&Candidate,now:u64)->Result<()>{
        self.ready()?;let r=self.window.reopen_for_revision(c,now);self.commit(r)
    }
    /// Trusted supervisor calls only AFTER proving the exact old worker is
    /// stopped/reaped. No automatic re-execution, refund or candidate creation.
    pub fn confirm_stopped(&mut self,a:&Attempt)->Result<()>{
        if self.poisoned{return Err(StoreError::Poisoned)}
        let r=self.window.interrupted(a);self.commit(r)?;
        self.recovering=self.window.leases.values().any(|c|c.active.is_some())&&self.recovering;
        Ok(())
    }
    /// The Hub's own answer took this lease back and its unit is proven
    /// stopped: the next claim is free, what was reserved stays spent.
    pub fn lease_given_back(&mut self,lease:&str,now:u64)->Result<()>{
        self.ready()?;
        let r=self.window.lease_given_back(lease,now);self.commit(r)
    }
    /// Caller must stop/reap any active worker before revocation. During
    /// recovery, use confirm_stopped first to keep unresolved attempts visible.
    pub fn revoke(&mut self,lease:&str)->Result<()>{
        self.ready()?;
        if self.window.leases.get(lease).is_some_and(|c|c.active.is_some()){return Err(StoreError::RecoveryRequired)}
        let r=self.window.revoke(lease);self.commit(r)
    }
}
/// Typed allocation over the SAME exclusive lock, atomic state file and
/// DeviceWindow reservation engine. No legacy open, mutable inner access,
/// migration, refund, alternate queue or second allocation ledger.
pub struct CpuTimeDevice(DurableDevice);

/// A local veto only. The owner can withdraw while the supervisor holds
/// the device ledger. Only the exclusive device holder may explicitly resume.
/// A missing, replaced, busy or malformed permit always inhibits work.
// Linux open(2) flag values differ by architecture; a wrong value silently
// follows symlinks (0o400000 is O_LARGEFILE on arm64).
#[cfg(all(target_os="linux",any(target_arch="x86_64",target_arch="x86")))]
const O_NOFOLLOW:i32=0o400000;
#[cfg(all(target_os="linux",any(target_arch="aarch64",target_arch="arm")))]
const O_NOFOLLOW:i32=0o100000;
#[cfg(target_os="linux")]
const O_NONBLOCK:i32=0o4000;
#[cfg(target_os="linux")]
pub struct LinuxOwnerControl {
    dir:PathBuf,
    lock_id:(u64,u64),
    node:String,
}
#[cfg(target_os="linux")]
impl LinuxOwnerControl {
    /// Only the veto is available without the ledger lock. Address the
    /// existing private device directory, never initialize a new one here.
    pub fn stop_at(dir:&Path)->Result<()>{
        use std::os::unix::fs::MetadataExt;
        if !dir.is_absolute(){return Err(StoreError::UntrustedDirectory);}
        let m=fs::symlink_metadata(dir.join("device.lock"))?;
        if !m.is_file() || m.uid()!=native_flock::uid() || m.nlink()!=1 || m.mode()&0o077!=0 ||
            !private_regular(&dir.join("device.state"))? {return Err(StoreError::UntrustedDirectory);}
        let veto=Self{dir:dir.into(),lock_id:(m.dev(),m.ino()),node:String::new()};
        veto.stop()
    }
    fn permit(&self,write:bool)->Result<File>{
        use std::os::unix::fs::MetadataExt;
        let dir=fs::symlink_metadata(&self.dir)?;
        let marker=fs::symlink_metadata(self.dir.join("device.lock"))?;
        if !dir.is_dir() || dir.uid()!=native_flock::uid() || dir.mode()&0o077!=0 ||
            !marker.is_file() || (marker.dev(),marker.ino())!=self.lock_id {
            return Err(StoreError::UntrustedDirectory);
        }
        let path=self.dir.join("linux.owner");
        let exists=private_regular(&path)?;
        if !exists&&!write{return Err(StoreError::Missing);}
        // Per-architecture Linux O_NOFOLLOW | O_NONBLOCK (no libc in this
        // crate). Never truncate before inspecting
        // the pinned descriptor, including on an owner stop.
        let f=OpenOptions::new().read(true).write(write).create_new(!exists)
            .mode(0o600).custom_flags(O_NOFOLLOW|O_NONBLOCK).open(path)?;
        let m=f.metadata()?;
        if !m.is_file() || m.uid()!=native_flock::uid() || m.nlink()!=1 || m.mode()&0o077!=0{
            return Err(StoreError::UntrustedDirectory);
        }
        Ok(f)
    }
    fn set(&self,enable:bool)->Result<()>{
        let mut f=self.permit(true)?;
        f.lock()?;
        f.set_len(0)?;
        if enable{f.write_all(self.node.as_bytes())?;}
        f.sync_all()?;
        File::open(&self.dir)?.sync_all()?;
        // Said, not left to the close: a program that is started at this moment holds a copy of the file until it runs, and
        // `enabled` would read that as a stop.
        f.unlock()?;
        Ok(())
    }
    /// Inhibit admission now. Successful persistence is not proof of exit.
    pub fn stop(&self)->Result<()>{self.set(false)}
    pub fn enabled(&self)->bool{
        if self.node.is_empty(){return false;}
        let Ok(mut f)=self.permit(false)else{return false;};
        if f.try_lock_shared().is_err(){return false;}
        let mut buf=[0u8;257];
        f.read(&mut buf).is_ok_and(|n|&buf[..n]==self.node.as_bytes() &&
            f.metadata().is_ok_and(|m|m.len()==n as u64))
    }
}
#[cfg(target_os="linux")]
impl CpuTimeDevice {
    pub fn linux_owner_control(&self)->Result<LinuxOwnerControl>{
        use std::os::unix::fs::MetadataExt;
        let m=self.0._lock.0.metadata()?;
        Ok(LinuxOwnerControl{dir:self.0.dir.clone(),lock_id:(m.dev(),m.ino()),node:self.node_id().to_owned()})
    }
    /// Authenticated local owner action only. Never invoke on open or reconnect.
    /// No grant, new lease or budget reset follows from this operation.
    pub fn linux_owner_resume(&mut self)->Result<()>{
        self.0.ready()?;
        if self.has_unresolved() || self.pending_claim().is_some(){return Err(StoreError::RecoveryRequired);}
        self.linux_owner_control()?.set(true)
    }
    /// Only interrupted attempts with positive local confirmation count.
    /// Never treat an empty, expired or unclaimed window as a worker exit.
    pub fn linux_confirmed_interruptions(&self)->usize{
        self.0.window.leases.values().filter(|c|Self::proven_stopped(c)).count()
    }
}

// Android TEST-ONLY stopped-owner recovery (ATLAS MAIL-D3D34567).
// A bare marker can also result from data loss; the caller must have
// independently confirmed this installation's failed-init history and
// explicit owner authorization. This is not a general corruption remedy.
#[cfg(any(target_os="android",target_os="linux"))]
mod failed_init_marker{
    use super::*;
    use std::os::unix::fs::MetadataExt;
    const PREFIX:&str="device.lock.never-initialized-";
    fn valid_node(node:&str)->bool{
        node.strip_prefix("nod_").is_some_and(|s|s.len()==16&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
    }
    fn sole_entry(dir:&Path)->Result<Option<PathBuf>>{
        let mut it=fs::read_dir(dir)?;
        let first=it.next().transpose()?.map(|e|e.path());
        if it.next().transpose()?.is_some(){return Ok(None);}
        Ok(first)
    }
    fn dir_pin(dir:&Path)->Result<File>{
        let m=fs::symlink_metadata(dir)?;
        if !m.is_dir()||m.mode()&0o077!=0||m.uid()!=native_flock::uid(){return Err(StoreError::UntrustedDirectory);}
        let f=File::open(dir)?;let pinned=f.metadata()?;
        if pinned.dev()!=m.dev()||pinned.ino()!=m.ino(){return Err(StoreError::UntrustedDirectory);}
        Ok(f)
    }
    fn exact_dir(dir:&Path,f:&File)->Result<()>{
        let a=fs::symlink_metadata(dir)?;let b=f.metadata()?;
        if !a.is_dir()||a.dev()!=b.dev()||a.ino()!=b.ino()||a.uid()!=native_flock::uid()||a.mode()&0o077!=0{
            return Err(StoreError::UntrustedDirectory);
        }Ok(())
    }
    fn valid_marker(m:&fs::Metadata)->bool{
        m.is_file()&&m.uid()==native_flock::uid()&&m.mode()&0o777==0o600&&m.len()==0&&m.nlink()==1
    }
    fn exact_marker(path:&Path,held:&DeviceLock)->Result<()>{
        let a=fs::symlink_metadata(path)?;let b=held.0.metadata()?;
        if !valid_marker(&a)||!valid_marker(&b)||a.dev()!=b.dev()||a.ino()!=b.ino(){return Err(StoreError::UntrustedDirectory);}
        Ok(())
    }
    fn acquire_marker(path:&Path)->Result<DeviceLock>{
        if !valid_marker(&fs::symlink_metadata(path)?){return Err(StoreError::UntrustedDirectory);}
        // Linux/Bionic O_NOFOLLOW. Never follow a substituted symlink.
        let f=OpenOptions::new().read(true).write(true).custom_flags(0x20000).open(path)?;
        try_exclusive(&f)?;let held=DeviceLock(f);
        exact_marker(path,&held)?;Ok(held)
    }
    fn move_marker(dir:&Path,pin:&File,path:&Path,to:&Path,held:&DeviceLock)->Result<()>{
        exact_dir(dir,pin)?;exact_marker(path,held)?;
        if sole_entry(dir)?.as_deref()!=Some(path){return Err(StoreError::Exists);}
        match fs::symlink_metadata(to){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),Ok(_)=>return Err(StoreError::Exists)
        }
        // Trusted private single-supervisor namespace; the original flock
        // stays held through the rename and directory durability barrier.
        fs::rename(path,to)?;exact_marker(to,held)?;held.0.sync_all()?;pin.sync_all()?;Ok(())
    }
    pub(super) fn archive(dir:&Path,node:&str,now:u64)->Result<()>{
        if !valid_node(node)||now==0{return corrupt();}
        let pin=dir_pin(dir)?;let path=dir.join("device.lock");
        if sole_entry(dir)?.as_deref()!=Some(path.as_path()){return Err(StoreError::Exists);}
        let held=acquire_marker(&path)?;
        let to=dir.join(format!("{PREFIX}{node}-{now}.pending"));
        move_marker(dir,&pin,&path,&to,&held)
    }
    pub(super) fn consume_and_create(dir:&Path,node:&str,budget:ProfiledBudget,start:u64,end:u64,max_leases:usize)
        ->Result<Option<CpuTimeDevice>>{
        if !valid_node(node){return corrupt();}
        let Some(path)=sole_entry(dir)?else{return Ok(None);};
        let Some(name)=path.file_name().and_then(|s|s.to_str())else{return Ok(None);};
        if !name.starts_with(PREFIX)||!name.ends_with(".pending"){return Ok(None);}
        let base=format!("{PREFIX}{node}-");
        let time=name.strip_prefix(&base).and_then(|v|v.strip_suffix(".pending"))
            .and_then(|v|v.parse::<u64>().ok()).filter(|&v|v>0);
        if time.is_none(){return Err(StoreError::UntrustedDirectory);}
        let pin=dir_pin(dir)?;let held=acquire_marker(&path)?;
        let used=dir.join(format!("{}{}",name.trim_end_matches(".pending"),".used"));
        // Consume exactly once BEFORE fresh create. If interrupted, a sole
        // .used marker never authorizes another allocation; fail closed.
        move_marker(dir,&pin,&path,&used,&held)?;
        let device=CpuTimeDevice::create(dir,node.into(),budget,start,end,max_leases)?;
        Ok(Some(device))
    }
}
impl CpuTimeDevice{
    /// Only for the explicitly authorized Android failed-init trial.
    /// Never infer historical absence from a missing state file alone.
    #[cfg(any(target_os="android",target_os="linux"))]
    pub fn archive_failed_init_marker(dir:&Path,node:&str,now:u64)->Result<()>{
        failed_init_marker::archive(dir,node,now)
    }
    /// Existing authenticated Start consumes an owner-repaired marker once.
    #[cfg(any(target_os="android",target_os="linux"))]
    pub fn initialize_repaired_marker(dir:&Path,node:&str,budget:ProfiledBudget,start:u64,end:u64,max_leases:usize)->Result<Option<Self>>{
        failed_init_marker::consume_and_create(dir,node,budget,start,end,max_leases)
    }
    /// Explicit installer allocation; caller must authenticate this window.
    /// No default allocation or reinterpretation of preexisting state.
    pub fn create(dir:&Path,node:String,allocation:ProfiledBudget<'_>,starts:u64,expires:u64,max_leases:usize)->Result<Self>{
        if allocation.profile!=CPU_TIME_US_V1||allocation.budget.ai_tokens!=0||
            allocation.budget.compute_units==0||allocation.budget.compute_units>JSON_SAFE_MAX||
            starts==0||expires>JSON_SAFE_MAX{return Err(StoreError::Device(DeviceDeny::InvalidAllocation));}
        let w=DeviceWindow::new(node,allocation.budget,starts,expires,max_leases).map_err(StoreError::Device)?;
        Ok(Self(DurableDevice::create_inner(dir,w,true)?))
    }
    pub fn open(dir:&Path)->Result<Self>{Ok(Self(DurableDevice::open_inner(dir,true)?))}
    pub fn open_diagnostic(dir:&Path)->std::result::Result<Self,LedgerOpenFailure>{
        let mut detail=LedgerOpenFailure::Other;
        DurableDevice::open_classified(dir,true,&mut detail).map(Self).map_err(|e|
            if detail!=LedgerOpenFailure::Other{detail}else{LedgerOpenFailure::from_store(&e)})
    }
    pub fn remaining_cpu_us(&self)->u64{self.0.remaining().compute_units}
    pub fn starts_at_ms(&self)->u64{self.0.window.starts_at_ms}
    /// Check the exact original allocated day against the existing
    /// persisted allocation and cumulative sample. No second ledger,
    /// rollover or refill. Allocated providers always project the full
    /// immutable day ceiling; any changed ceiling denies until a lawful
    /// subsequent allocation is established by the owner host.
    pub fn matches_allocated_day(&self,start:u64,end:u64,daily:u64)->bool{
        let w=&self.0.window;
        if self.0.ready().is_err()||start!=w.starts_at_ms||end!=w.expires_at_ms||
            daily==0||daily>JSON_SAFE_MAX||end<=start||end-start>86_400_000||
            w.remaining.compute_units>daily{return false;}
        match w.compute_sample.last{
            // Untouched since it was opened: a job of this day would have left its sample. A lease of a job from before may
            // reach over midnight into it.
            None=>w.claim_hold.is_none()&&w.remaining.compute_units==daily&&w.leases.values().all(Self::reconciled_terminal),
            Some(o)=>o.availability==Availability::Available(daily)&&
                w.compute_sample.remaining.is_some_and(|n|n<=daily),
        }
    }
    // CPU profile has no reopen-for-revision API. Ready with a retained
    // begun attempt id is the existing durable proven-stop tombstone.
    // Never infer a stop from expiry of an active or never-started lease.
    fn proven_stopped(c:&Core)->bool{
        c.phase==Phase::Ready&&c.last_id>0&&c.active.is_none()&&c.candidate.is_none()
    }
    fn reconciled_terminal(c:&Core)->bool{
        c.active.is_none()&&((c.phase==Phase::Candidate&&c.candidate.is_some())||Self::proven_stopped(c))
    }
    /// Read only. An interrupted workload is not a new mission grant.
    /// Retain its full reservation and wait until the original lease lapses.
    pub fn has_unexpired_stopped_lease(&self,now:u64)->Result<bool>{
        self.0.ready()?;
        let w=&self.0.window;
        if now<w.last_now_ms||now<w.starts_at_ms{return Err(StoreError::Device(DeviceDeny::ClockRegression));}
        Ok(w.leases.values().any(|c|Self::proven_stopped(c)&&c.scope.expires_at_ms>now))
    }
    /// Same owner allocation, new nonoverlapping period, no historical work.
    /// The caller supplies fresh authorized policy and trusted time. A used
    /// window requires receipt-aware reconciliation, never this shortcut.
    /// The exclusive lock and atomic snapshot publication remain unchanged.
    pub fn renew_unused_allocation(&mut self,node:&str,start:u64,end:u64,daily:u64,now:u64)->Result<()>{
        self.renew_unused_allocation_policy(node,start,end,daily,now,false)
    }
    /// A fresh installer policy may change the next allocation only after the
    /// previous period ends; it may never reset an active or used window.
    pub fn renew_unused_allocation_policy(&mut self,node:&str,start:u64,end:u64,daily:u64,now:u64,owner_reconsented:bool)->Result<()>{
        self.0.ready()?;
        let w=&self.0.window;
        if node!=w.node_id()||start<w.expires_at_ms||now<w.last_now_ms||start==0||start>now||now>=end||
            end>JSON_SAFE_MAX||end-start>86_400_000||daily==0||daily>JSON_SAFE_MAX||(!owner_reconsented&&daily!=w.remaining.compute_units)||
            w.remaining.ai_tokens!=0||!w.leases.is_empty()||w.claim_hold.is_some()||
            w.compute_sample.last.is_some()||w.compute_sample.remaining.is_some()||
            w.ai_sample.last.is_some()||w.ai_sample.remaining.is_some()||!self.0.cpu_usage.is_empty(){
            return Err(StoreError::Device(DeviceDeny::InvalidAllocation));
        }
        let mut next=DeviceWindow::new(node.to_owned(),Budget{compute_units:daily,ai_tokens:0},start,end,w.max_leases).map_err(StoreError::Device)?;
        next.last_now_ms=now;
        self.0.window=next;
        self.0.persist()
    }
    /// Only the trusted authenticated adapter may supply exact positive return
    /// receipts. Keep all original lease tombstones and measured usage in the
    /// active snapshot; preserve the prior debit snapshot before publishing the
    /// next owner-authorized, nonoverlapping period. No refund within a period.
    pub fn renew_reconciled_allocation(&mut self,node:&str,start:u64,end:u64,daily:u64,now:u64,verified:&[Candidate])->Result<()>{
        self.renew_reconciled_allocation_policy(node,start,end,daily,now,verified,false)
    }
    pub fn renew_reconciled_allocation_policy(&mut self,node:&str,start:u64,end:u64,daily:u64,now:u64,verified:&[Candidate],owner_reconsented:bool)->Result<()>{
        self.0.ready()?;
        let w=&self.0.window;
        let deny=||StoreError::RecoveryRequired;
        if node!=w.node_id()||start<w.expires_at_ms||now<w.last_now_ms||start==0||start>now||now>=end||
            end>JSON_SAFE_MAX||end-start>86_400_000||daily==0||daily>JSON_SAFE_MAX||w.remaining.ai_tokens!=0||
            w.claim_hold.is_some()||w.leases.is_empty()||w.leases.values().any(|c|
                c.scope.expires_at_ms>start||!Self::reconciled_terminal(c)){return Err(deny());}
        let old_cap=match w.compute_sample.last{
            Some(Observation{availability:Availability::Available(n),..})=>n,
            None if w.leases.values().all(|c|c.scope.expires_at_ms<=w.starts_at_ms)=>w.remaining.compute_units,
            _=>return Err(deny()),
        };
        if (!owner_reconsented&&daily!=old_cap)||w.remaining.compute_units>old_cap{return Err(deny());}
        let current=self.recovery_candidates_since(Some(w.starts_at_ms))?;
        if !day::exact_renewal_candidates(&current,verified){return Err(deny());}
        for c in &current{if self.recovery_path(c)?.is_none(){return Err(deny());}}
        let retired=w.leases.values().filter(|c|c.scope.expires_at_ms>w.starts_at_ms).count();
        let slots=w.max_leases.checked_add(retired).ok_or_else(deny)?;
        self.archive_window()?;
        let w=&mut self.0.window;
        w.starts_at_ms=start;w.expires_at_ms=end;w.last_now_ms=now;
        w.remaining=Budget{compute_units:daily,ai_tokens:0};w.compute_sample=Sample::default();w.max_leases=slots;
        self.0.persist()
    }
    /// Preserve the exact committed snapshot before a window is replaced: a copy
    /// written beside, brought to the disk and moved into its place. Not a hard
    /// link: Android lets no installed app make one, and every phone stood still
    /// on the first day after a job. A cut leaves the old day whole and at most
    /// a copy beside it that nobody takes for the archive; an archive that is
    /// there already counts only with exactly these bytes.
    fn archive_window(&mut self)->Result<()>{
        let w=&self.0.window;
        let archive=self.0.dir.join(format!("cpu-window-{}-{}.state",w.starts_at_ms,w.expires_at_ms));
        let original=encode(w,true,&self.0.cpu_usage)?;
        let state=self.0.dir.join("device.state");
        if !private_regular(&state)?{return Err(StoreError::RecoveryRequired);}
        let mut existing=Vec::new();File::open(&state)?.take((MAX_BYTES+1) as u64).read_to_end(&mut existing)?;
        if original!=existing{return Err(StoreError::Corrupt);}
        if !private_regular(&archive)?{
            let beside=self.0.dir.join(format!("cpu-window-{}-{}.state.next",w.starts_at_ms,w.expires_at_ms));
            if private_regular(&beside)?{fs::remove_file(&beside)?;}
            let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&beside)?;
            f.write_all(&original)?;f.sync_all()?;drop(f);
            fs::rename(&beside,&archive)?;
        }
        let mut archived=Vec::new();File::open(&archive)?.take((MAX_BYTES+1) as u64).read_to_end(&mut archived)?;
        if archived!=original{return Err(StoreError::Corrupt);}
        File::open(&archive)?.sync_all()?;File::open(&self.0.dir)?.sync_all()?;
        Ok(())
    }
    /// Open (or adopt) the current UTC day's window (see device::day). The
    /// trusted adapter supplies the exact positive receipt of every retained
    /// result; a unit, a pending claim or an unreturned result holds it back.
    pub fn open_day_allocation(&mut self,now:u64,until:u64,daily:u64,verified:&[Candidate])->Result<DayOutcome>{
        day::open(self,now,until,daily,verified)
    }
    /// What a cut (power, an app that the system ended) left behind, by the one
    /// rule of every platform (`recovery::cut`): the unit or the claim is over
    /// when its lease can not stand any more, stays spent and never runs again.
    /// Some(t): a unit's lease may stand until then. None: nothing holds it, or
    /// only a claim that the Hub can still be asked about.
    pub fn settle_cut(&mut self,node:&str,agent:&str,now:u64)->Result<Option<u64>>{
        use super::recovery::{cut,Cut};
        let w=&self.0.window;
        if w.node_id()!=node||w.claim_hold.as_ref().is_some_and(|h|h.agent!=agent)||
            w.leases.values().any(|c|c.scope.agent!=agent||c.scope.node!=node){return Err(StoreError::RecoveryRequired);}
        if now<w.last_now_ms{return Err(StoreError::Device(DeviceDeny::ClockRegression));}
        let active=w.leases.values().any(|c|c.active.is_some());
        match cut(w,now){
            Cut::Until(t) if active=>Ok(Some(t)),
            Cut::Nothing|Cut::Until(_)=>Ok(None),
            Cut::Over{units,claim}=>{
                for a in &units{self.confirm_stopped(a)?;}
                if let Some(key)=claim{self.release_proven_unstarted_claim(&key,now)?;}
                Ok(None)
            }
        }
    }
    /// The owner's limit that today's window was opened with, and what of it is
    /// spent. None: this is not the window of that day.
    pub fn day_limit(&self,start:u64,end:u64)->Option<(u64,u64)>{
        let w=&self.0.window;
        if self.0.ready().is_err()||w.starts_at_ms!=start||w.expires_at_ms!=end{return None;}
        let limit=match w.compute_sample.last{
            Some(Observation{availability:Availability::Available(n),..})=>n,
            None=>w.remaining.compute_units,_=>return None,
        };
        Some((limit,limit.checked_sub(w.remaining.compute_units)?))
    }
    /// The Hub's receipt for this result lies beside its spool: written by
    /// Connect after the authenticated answer (execution-journal.mjs), and it
    /// names these exact bytes and this exact result. No network is used.
    pub fn has_receipt(&self,c:&Candidate,sha256:impl Fn(&[u8])->[u8;32])->Result<bool>{
        let Some(path)=self.recovery_path(c)? else{return Ok(false);};
        let read=|p:&Path|->Result<Option<Vec<u8>>>{
            // recovery_path has just seen both as plain private files in our own folder.
            match File::open(p){
                Ok(f)=>{let mut b=Vec::new();f.take(262_145).read_to_end(&mut b)?;if b.len()>262_144{return corrupt();}Ok(Some(b))}
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),
                Err(e)=>Err(e.into()),
            }
        };
        let mut r=path.as_os_str().to_os_string();r.push(".receipt");
        let(Some(raw),Some(got))=(read(&path)?,read(Path::new(&r))?) else{return Ok(false);};
        let hex=|b:&[u8]|b.iter().map(|v|format!("{v:02x}")).collect::<String>();
        let a=&c.attempt.scope;
        // Field order and form are the writer's own; a name with anything to escape is no name of ours.
        let want=format!("{{\"version\":1,\"candidate_sha256\":\"{}\",\"receipt\":{{\"status\":\"SUBMITTED_FOR_REVIEW\",\"issue_id\":\"{}\",\"agent_id\":\"{}\",\"lease_id\":\"{}\",\"artifact_sha256\":\"{}\",\"criteria_revision\":{}",
            hex(&sha256(&raw)),a.mission,a.agent,a.lease,hex(&c.artifact_sha256),c.policy_revision.unwrap_or(0));
        if [&a.mission,&a.agent,&a.lease].iter().any(|v|v.contains(['"','\\'])||v.chars().any(char::is_control)){return Ok(false);}
        Ok(got.starts_with(want.as_bytes())&&matches!(got.get(want.len()),Some(b',')|Some(b'}')))
    }
    /// The latest time this ledger has seen.
    pub fn last_used_ms(&self)->u64{self.0.window.last_now_ms}
    /// A cut (power, a killed process, an answer that never came) can leave a
    /// claim or a begun unit behind. Neither may hold the computer for ever,
    /// and neither may ever run twice. Time decides, nothing is guessed:
    /// - A claim that is only held was never begun: begin_held_claim is durable
    ///   BEFORE a child exists. The Hub may have given a lease for it; after
    ///   the longest lease it is over there too, and the hold is let go.
    /// - A begun unit is over when its own lease is and no worker of ours lives
    ///   (`worker_gone`). It counts as stopped: all it reserved stays spent.
    /// The key stays used, so this device never takes that claim up again.
    /// `now` is the Hub's time. `closed` hears each mission that is given up.
    /// Returns when to come back, or None: free.
    pub fn settle_lost(&mut self,now:u64,worker_gone:impl FnOnce()->bool,mut closed:impl FnMut(&str))->Result<Option<u64>>{
        const LONGEST_LEASE_MS:u64=30*60_000;
        const MARGIN_MS:u64=day::AFTER_LEASE_MS;
        let last=self.0.window.last_now_ms;
        if now<last{return Err(StoreError::Device(DeviceDeny::ClockRegression));}
        let begun=self.unresolved();
        if let Some(end)=begun.iter().map(|a|a.scope.expires_at_ms).max(){
            let until=end.saturating_add(MARGIN_MS);
            if now<until{return Ok(Some(until));}
            if !worker_gone(){return Ok(Some(now.saturating_add(MARGIN_MS)));}
            for a in &begun{self.confirm_stopped(a)?;closed(&a.scope.mission);}
        }
        if let Some(h)=self.pending_claim().cloned(){
            let until=last.saturating_add(LONGEST_LEASE_MS+MARGIN_MS);
            if now<until{return Ok(Some(until));}
            self.release_proven_unstarted_claim(&h.key,now)?;closed(&h.mission);
        }
        Ok(None)
    }
    pub fn node_id(&self)->&str{self.0.node_id()}
    pub fn expires_at_ms(&self)->u64{self.0.expires_at_ms()}
    pub fn new_lease_slots(&self,now:u64)->Result<usize>{self.0.new_lease_slots(now)}
    /// Grow the existing allocation's lease table by one, only for a new
    /// locally admissible verified workload. No new budget, no tombstone
    /// deletion, no slot release on revoke. The existing snapshot byte limit
    /// remains the real storage guard (scope strings <=256 bytes each).
    pub fn ensure_cpu_lease_slot(&mut self,required:u64,now:u64)->Result<()>{
        self.0.ready()?;
        let w=&self.0.window;
        if required==0||required>w.remaining.compute_units||w.claim_hold.is_some()||
            w.leases.values().any(|c|c.active.is_some())||self.has_unexpired_stopped_lease(now)?{return Err(StoreError::RecoveryRequired);}
        if self.new_lease_slots(now)?>0{return Ok(());}
        let bytes=encode(w,true,&self.0.cpu_usage)?;
        let next=super::one_more_lease_slot(bytes.len(),w.max_leases)?;
        self.0.window.max_leases=next;
        self.0.persist()
    }
    pub fn preview_cpu_us(&self,owner:ProfiledBudget<'_>,observed:ProfiledResources<'_>,
        enforced:ProfiledResources<'_>,now:u64)->Result<u64>{
        let minimum=ProfiledBudget{profile:CPU_TIME_US_V1,budget:crate::Budget{compute_units:1,ai_tokens:0}};
        let r=Self::projection(minimum,owner,observed,enforced,now)?;
        Ok(self.0.preview_budget(r,now)?.compute_units)
    }
    pub fn pending_claim(&self)->Option<&ClaimHold>{self.0.pending_claim()}
    pub fn has_unresolved(&self)->bool{self.0.has_unresolved()}
    pub fn unresolved(&self)->Vec<Attempt>{self.0.unresolved()}
    // Exact same-unit observed and enforced inputs, never a cap-derived
    // sample. Keep oldest observation/earliest expiry, then use the
    // existing durable device's no-refill and single-slot rules.
    fn projection(required:ProfiledBudget<'_>,owner:ProfiledBudget<'_>,
        observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,now:u64)->Result<Resources>{
        super::cpu_projection(required,owner,observed,enforced,now)
    }
    /// Persist the original stable claim key BEFORE the typed remote claim.
    pub fn hold_claim(&mut self,h:ClaimHold,required:ProfiledBudget<'_>,owner:ProfiledBudget<'_>,
        observed:ProfiledResources<'_>,enforced:ProfiledResources<'_>,now:u64)->Result<()>{
        if h.required!=required.budget{return Err(StoreError::Device(DeviceDeny::ClaimMismatch));}
        let projected=Self::projection(required,owner,observed,enforced,now)?;
        self.0.hold_claim(h,projected,now)
    }
    /// Caller must independently authenticate exact profiled lease receipt
    /// and grant. Reserve once on the original hold, before any spawn.
    pub fn begin_held_claim(&mut self,key:&str,a:Attempt,o:&MissionOffer,g:&AdmissionGrant,
        required:ProfiledBudget<'_>,owner:ProfiledBudget<'_>,observed:ProfiledResources<'_>,
        enforced:ProfiledResources<'_>,now:u64)->Result<()>{
        if required.budget!=a.reservation||required.budget!=o.required||required.budget!=g.required||
            owner.budget!=g.owner_limit{return Err(StoreError::Device(DeviceDeny::ClaimMismatch));}
        let projected=Self::projection(required,owner,observed,enforced,now)?;
        self.0.begin_held_claim(key,a,owner.budget,o,g,projected,now)
    }
    /// Trusted executor ONLY after verified exact invocation measurement and
    /// positive recursive reap. Invalid or excessive use cannot publish a
    /// candidate; caller may separately confirm the proven stopped attempt.
    /// Usage and candidate are committed atomically in the original snapshot.
    pub fn finish_after_reap(&mut self,a:&Attempt,digest:[u8;32],used_cpu_us:u64,now:u64)->Result<Candidate>{
        self.0.ready()?;
        if used_cpu_us==0||used_cpu_us>a.reservation.compute_units||a.reservation.ai_tokens!=0{
            return Err(StoreError::Device(DeviceDeny::ClaimMismatch));
        }
        let result=self.0.window.finish(a,digest,now);
        if result.is_ok(){self.0.cpu_usage.insert(a.scope.lease.clone(),used_cpu_us);}
        self.0.commit(result)
    }
    /// Android serial allocated supply only. Release *unused* local reservation
    /// after exact successful worker reap, in the SAME atomic snapshot as its
    /// candidate and actual usage. Never refund used CPU, an interrupted or
    /// uncertain invocation, or the lease's own replay/attempt budget.
    pub fn finish_after_reap_measured(&mut self,a:&Attempt,digest:[u8;32],used_cpu_us:u64,now:u64)->Result<Candidate>{
        self.0.ready()?;
        let deny=||StoreError::Device(DeviceDeny::ClaimMismatch);
        if used_cpu_us==0||used_cpu_us>a.reservation.compute_units||a.reservation.ai_tokens!=0{return Err(deny());}
        let w=&self.0.window;
        if w.claim_hold.is_some()||w.leases.values().filter(|c|c.active.is_some()).count()!=1||
            w.leases.get(&a.scope.lease).and_then(|c|c.active.as_ref())!=Some(a)||self.0.cpu_usage.contains_key(&a.scope.lease){return Err(deny());}
        let (ceiling,left)=match (w.compute_sample.last,w.compute_sample.remaining){
            (Some(Observation{availability:Availability::Available(n),..}),Some(left)) if left<=n&&left==w.remaining.compute_units=>(n,left),
            _=>return Err(deny()),
        };
        let unused=a.reservation.compute_units-used_cpu_us;
        let next=left.checked_add(unused).filter(|n|*n<=ceiling).ok_or_else(deny)?;
        let result=self.0.window.finish(a,digest,now);
        if result.is_ok(){
            self.0.window.remaining.compute_units=next;
            self.0.window.compute_sample.remaining=Some(next);
            self.0.cpu_usage.insert(a.scope.lease.clone(),used_cpu_us);
        }
        self.0.commit(result)
    }
    pub fn candidate(&self,lease:&str)->Result<Option<(Candidate,u64)>>{
        match self.0.candidate(lease)?{
            None=>Ok(None),
            Some(c)=>Ok(Some((c,*self.0.cpu_usage.get(lease).ok_or(StoreError::Corrupt)?))),
        }
    }
    /// Exact evidence for signing; no extra ledger, writes or new debit.
    pub fn usage_evidence(&self,expected:&Candidate)->Result<CpuUsageEvidence>{
        let(c,used)=self.candidate(&expected.attempt.scope.lease)?.ok_or(StoreError::Missing)?;
        if &c!=expected{return Err(StoreError::ReturnDenied);}
        super::return_journal::usage_evidence(c,used,self.node_id())
    }
    /// Enumerate exact durable candidates for receipt reconciliation only.
    /// Active/unreconciled workers are not candidates. This does not imply
    /// submission, authority, or a positive historical receipt.
    pub fn recovery_candidates(&self)->Result<Vec<Candidate>>{
        self.recovery_candidates_since(None)
    }
    // Validate every retained candidate, even outside the requested window.
    // Only materialize the selected candidates; do not clone historical
    // tombstones or look up a lease again while already walking its entry.
    fn recovery_candidates_since(&self,after:Option<u64>)->Result<Vec<Candidate>>{
        self.0.ready()?;
        super::snapshot::cpu_recovery_candidates(&self.0.window,&self.0.cpu_usage,after)
    }
    /// First typed publication uses the same exclusive state lock, private
    /// immutable spool, dual fresh-authorization check and original key.
    /// Refresh is a trusted CPU-profile binding/local authority adapter;
    /// no legacy authority can be inferred from a candidate or receipt.
    pub fn dispatch_return_with_uses<T,F,S>(&self,lease_id:&str,origin:&str,handle:&str,retry_key:&str,
        content:&str,verified_digest:[u8;32],max_age_ms:u64,uses:&[ArtifactUse],mut refresh:F,send:S)->Result<T>
        where F:FnMut(&Candidate)->Option<(crate::hub_binding::HubBinding,AdmissionGrant,u64)>,
              S:FnOnce(&Path)->T{
        let (c,used)=self.candidate(lease_id)?.ok_or(StoreError::Missing)?;
        if used==0||used>c.attempt.reservation.compute_units{return Err(StoreError::ReturnDenied);}
        self.0.dispatch_return_with_uses(lease_id,origin,handle,retry_key,content,verified_digest,max_age_ms,uses,
            |persisted|{
                if persisted!=&c{return None;}
                let (b,g,now)=refresh(persisted)?;
                if b.required.ai_tokens!=0||g.required.ai_tokens!=0||g.owner_limit.ai_tokens!=0{return None;}
                Some((b,g,now))
            },send)
    }
    pub fn dispatch_return_verified<T,F,P,S>(&self,lease_id:&str,origin:&str,handle:&str,retry_key:&str,
        content:&str,verified_digest:[u8;32],max_age_ms:u64,uses:&[ArtifactUse],mut refresh:F,sign:P,send:S)->Result<(T,NodeExecutionProof)>
        where F:FnMut(&Candidate)->Option<(crate::hub_binding::HubBinding,AdmissionGrant,u64)>,
              P:FnOnce(&crate::hub_binding::HubBinding,&AdmissionGrant,&Candidate,u64)->Option<NodeExecutionProof>,
              S:FnOnce(&Path)->T{
        let(c,used)=self.candidate(lease_id)?.ok_or(StoreError::Missing)?;
        if used==0||used>c.attempt.reservation.compute_units{return Err(StoreError::ReturnDenied);}
        self.0.dispatch_return_verified(lease_id,origin,handle,retry_key,content,verified_digest,max_age_ms,uses,
            |persisted|{
                if persisted!=&c{return None;}
                let(b,g,now)=refresh(persisted)?;
                if b.required.ai_tokens!=0||g.required.ai_tokens!=0||g.owner_limit.ai_tokens!=0{return None;}
                Some((b,g,now))
            },sign,send)
    }
    pub fn recovery_path(&self,c:&Candidate)->Result<Option<PathBuf>>{
        if self.candidate(&c.attempt.scope.lease)?.as_ref().map(|(one,_)|one)!=Some(c){return Err(StoreError::ReturnDenied);}
        self.0.recovery_path(c)
    }
    /// Exact proven stopped recovery; budget remains charged.
    pub fn confirm_stopped(&mut self,a:&Attempt)->Result<()>{self.0.confirm_stopped(a)}
    /// See `DeviceStore::lease_given_back`; only after the Hub's yes.
    pub fn lease_given_back(&mut self,lease:&str,now:u64)->Result<()>{self.0.lease_given_back(lease,now)}
    /// Exact proof of unstarted terminal disposition, never mere expiry.
    pub fn release_proven_unstarted_claim(&mut self,key:&str,now:u64)->Result<()>{
        self.0.release_proven_unstarted_claim(key,now)
    }
}
/// The Unix store's small durable operations for the one day rule.
impl DayLedger for CpuTimeDevice{
    fn day_window(&self)->&DeviceWindow{&self.0.window}
    fn day_window_mut(&mut self)->&mut DeviceWindow{&mut self.0.window}
    fn day_candidates_since_start(&self)->Result<Vec<Candidate>>{
        self.recovery_candidates_since(Some(self.0.window.starts_at_ms))
    }
    fn day_staged(&self,c:&Candidate)->Result<bool>{Ok(self.recovery_path(c)?.is_some())}
    fn day_archive(&mut self)->Result<()>{self.archive_window()}
    fn day_persist(&mut self)->Result<()>{self.0.persist()}
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64,Ordering};
    static SEQ:AtomicU64=AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp{fn new()->Self{
        let p=std::env::temp_dir().join(format!("aegis-node-store-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p)
    }}
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn b(c:u64,a:u64)->Budget{Budget{compute_units:c,ai_tokens:a}}
    fn w()->DeviceWindow{DeviceWindow::new("node".into(),b(100,100),100,1000,10).unwrap()}
    fn fixture()->(Attempt,MissionOffer,AdmissionGrant,Resources){
        let scope=Scope{mission:"m".into(),agent:"a".into(),node:"node".into(),lease:"l".into(),epoch:1,expires_at_ms:1000};
        let required=b(20,30);let obs=Some(Observation{availability:Availability::Available(100),observed_at_ms:100,expires_at_ms:999});
        (Attempt{scope:scope.clone(),id:1,reservation:required},MissionOffer{mission:"m".into(),policy_revision:1,open:true,required},
        AdmissionGrant{scope,policy_revision:1,required,owner_limit:b(100,100),allowed:true,expires_at_ms:999},Resources{compute:obs,ai:obs})
    }
    #[test] fn profiled_device_hold_and_usage_survive_restart_without_legacy_open(){
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let required=ProfiledBudget{profile:CPU_TIME_US_V1,budget:a.reservation};
        let owner=ProfiledBudget{profile:CPU_TIME_US_V1,budget:g.owner_limit};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        let h=ClaimHold{key:"task-1".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),owner,100,1000,10).unwrap();
        assert!(s.recovery_candidates().unwrap().is_empty());
        assert!(s.hold_claim(h.clone(),ProfiledBudget{profile:"legacy",..required},owner,sample,sample,101).is_err());
        s.hold_claim(h.clone(),required,owner,sample,sample,101).unwrap();drop(s);
        assert!(fs::read(t.0.join("device.state")).unwrap().starts_with(CPU_MAGIC));
        assert!(DurableDevice::open(&t.0).is_err());
        let mut s=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(s.pending_claim(),Some(&h));assert_eq!(s.remaining_cpu_us(),100);
        assert!(s.begin_held_claim("wrong",a.clone(),&o,&g,required,owner,sample,sample,102).is_err());
        s.begin_held_claim("task-1",a.clone(),&o,&g,required,owner,sample,sample,103).unwrap();
        assert_eq!(s.remaining_cpu_us(),80);
        assert!(s.finish_after_reap(&a,[1;32],21,104).is_err());
        assert!(s.candidate("l").unwrap().is_none());
        let c=s.finish_after_reap(&a,[1;32],7,104).unwrap();drop(s);
        assert!(DurableDevice::open(&t.0).is_err());
        let mut s=CpuTimeDevice::open(&t.0).unwrap();assert_eq!(s.candidate("l").unwrap(),Some((c.clone(),7)));
        let snapshot=fs::read(t.0.join("device.state")).unwrap();
        assert_eq!(s.recovery_candidates().unwrap(),vec![c.clone()]);
        assert_eq!(s.recovery_candidates_since(Some(999)).unwrap(),vec![c.clone()]);
        assert!(s.recovery_candidates_since(Some(1000)).unwrap().is_empty());
        assert_eq!(s.recovery_path(&c).unwrap(),None,"unpublished candidate remains visible, not a receipt");
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),snapshot);
        // A missing, zero or excessive usage record must never be mistaken
        // for an empty recovery queue or a valid candidate.
        s.0.cpu_usage.remove("l");
        assert!(matches!(s.recovery_candidates(),Err(StoreError::Corrupt)));
        assert!(matches!(s.recovery_candidates_since(Some(1000)),Err(StoreError::Corrupt)));
        assert!(matches!(s.recovery_candidates_since(Some(999)),Err(StoreError::Corrupt)));
        for invalid in [0,21]{
            s.0.cpu_usage.insert("l".into(),invalid);
            assert!(matches!(s.recovery_candidates(),Err(StoreError::Corrupt)));
            assert!(matches!(s.recovery_candidates_since(Some(1000)),Err(StoreError::Corrupt)));
        }
        s.0.cpu_usage.insert("l".into(),7);
        assert_eq!(s.recovery_candidates().unwrap(),vec![c.clone()]);
        let before=fs::read(t.0.join("device.state")).unwrap();
        let evidence=s.usage_evidence(&c).unwrap();
        assert_eq!(evidence.candidate(),&c);
        assert_eq!(evidence.used_cpu_us(),7);
        let mut other=c.clone();other.artifact_sha256=[2;32];
        assert!(s.usage_evidence(&other).is_err());
        for invalid in [0,21]{
            s.0.cpu_usage.insert("l".into(),invalid);
            assert!(s.usage_evidence(&c).is_err());
        }
        s.0.cpu_usage.remove("l");assert!(s.usage_evidence(&c).is_err());
        s.0.cpu_usage.insert("l".into(),7);
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),before);
        assert_eq!(s.remaining_cpu_us(),80);assert!(s.pending_claim().is_none());
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:a.reservation,checked_at_ms:104,expires_at_ms:a.scope.expires_at_ms};
        let missing=s.dispatch_return_verified("l","https://hub.example","a","retry-key-1","fixture",[1;32],30_000,&[],
            |_|Some((binding.clone(),g.clone(),105)),|_,_,_,_|None,|_|panic!("unsigned send"));
        assert!(matches!(missing,Err(StoreError::ReturnDenied)));
        let (bytes,_proof)=s.dispatch_return_verified("l","https://hub.example","a","retry-key-1","fixture",[1;32],30_000,&[],
            |_|Some((binding.clone(),g.clone(),105)),|_,_,c,at|Some(NodeExecutionProof{node_id:c.attempt.scope.node.clone(),
                key_generation:1,issued_at_ms:at,signature_b64:format!("{}==","A".repeat(86)),cpu_usage:Some(CpuUsageClaim{attempt_id:c.attempt.id,reserved_cpu_us:20,used_cpu_us:7})}),|p|fs::read_to_string(p).unwrap()).unwrap();
        assert!(bytes.starts_with("{\"version\":2,"));
        assert!(bytes.contains("\"node_proof\":{"));
        assert!(bytes.contains("\"used_cpu_us\":7"));
        assert!(s.dispatch_return_with_uses("l","https://hub.example","a","retry-key-1","fixture",[1;32],30_000,&[],
            |_|Some((binding.clone(),g.clone(),105)),|_|panic!("V2 downgrade")).is_err());
        assert!(bytes.contains("\"required\":{\"compute_units\":20,\"ai_tokens\":0,\"profile\":\"cpu_time_us_v1\"}"));
        let legacy=Temp::new();drop(DurableDevice::create(&legacy.0,w()).unwrap());
        assert!(CpuTimeDevice::open(&legacy.0).is_err());
    }
    #[cfg(target_os="linux")]
    #[test]
    fn linux_delayed_exit_cannot_clear_later_stop(){
        let t=Temp::new();
        let (mut first,mut offer,mut grant,mut resources)=fixture();
        first.reservation=b(20,0);
        first.scope.expires_at_ms=200;
        offer.required=first.reservation;
        grant.required=first.reservation;
        grant.owner_limit=b(100,0);
        resources.ai=None;
        let required=ProfiledBudget{profile:CPU_TIME_US_V1,budget:first.reservation};
        let owner=ProfiledBudget{profile:CPU_TIME_US_V1,budget:grant.owner_limit};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources};
        let mut d=CpuTimeDevice::create(&t.0,"node".into(),owner,100,1000,10).unwrap();
        let control=d.linux_owner_control().unwrap();
        let begin=|d:&mut CpuTimeDevice,key:&str,a:&Attempt,now|{
            assert!(control.enabled());
            assert!(!d.has_unexpired_stopped_lease(now).unwrap());
            let g=AdmissionGrant{scope:a.scope.clone(),expires_at_ms:a.scope.expires_at_ms-1,..grant.clone()};
            d.hold_claim(ClaimHold{key:key.into(),mission:"m".into(),agent:"a".into(),
                policy_revision:1,required:a.reservation},required,owner,sample,sample,now).unwrap();
            d.begin_held_claim(key,a.clone(),&offer,&g,required,owner,sample,sample,now+1).unwrap();
        };
        assert!(!control.enabled());
        d.linux_owner_resume().unwrap();
        begin(&mut d,"request-1",&first,101);
        control.stop().unwrap();
        assert!(d.linux_owner_resume().is_err());
        d.confirm_stopped(&first).unwrap();
        assert!(!control.enabled());
        d.linux_owner_resume().unwrap();
        let mut second=first.clone();
        second.scope.epoch+=1;
        second.scope.expires_at_ms=800;
        second.scope.lease="later".into(); // same numeric attempt ID on a different lease
        begin(&mut d,"request-2",&second,210);
        control.stop().unwrap();
        drop(d);
        let mut d=CpuTimeDevice::open(&t.0).unwrap();
        let mut wrong_epoch=second.clone();
        wrong_epoch.scope.epoch=first.scope.epoch;
        for stale in [&first,&wrong_epoch]{
            assert!(d.confirm_stopped(stale).is_err());
            assert_eq!(d.unresolved(),vec![second.clone()]);
            assert!(d.linux_owner_resume().is_err());
            assert!(!control.enabled());
        }
        drop(d);
        let mut d=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(d.unresolved(),vec![second.clone()]);
        assert!(d.new_lease_slots(900).is_err()); // expiry is not exit
        d.confirm_stopped(&second).unwrap();
        assert!(d.unresolved().is_empty()&&!control.enabled());
        assert_eq!(d.remaining_cpu_us(),60);
        d.linux_owner_resume().unwrap();
        assert!(control.enabled());
        fs::write(t.0.join("linux.owner"),b"other-node").unwrap();
        assert!(!control.enabled());
    }
    #[test] fn profiled_running_crash_keeps_charge_and_requires_exact_reap(){
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let required=ProfiledBudget{profile:CPU_TIME_US_V1,budget:a.reservation};
        let owner=ProfiledBudget{profile:CPU_TIME_US_V1,budget:g.owner_limit};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),owner,100,1000,10).unwrap();
        s.hold_claim(ClaimHold{key:"task-1".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation},required,owner,sample,sample,101).unwrap();
        s.begin_held_claim("task-1",a.clone(),&o,&g,required,owner,sample,sample,102).unwrap();drop(s);
        let mut s=CpuTimeDevice::open(&t.0).unwrap();assert_eq!(s.unresolved(),vec![a.clone()]);
        assert!(matches!(s.recovery_candidates(),Err(StoreError::RecoveryRequired)));
        assert!(matches!(s.finish_after_reap(&a,[1;32],7,103),Err(StoreError::RecoveryRequired)));
        let mut wrong=a.clone();wrong.id=2;assert!(s.confirm_stopped(&wrong).is_err());
        s.confirm_stopped(&a).unwrap();assert!(s.unresolved().is_empty());assert_eq!(s.remaining_cpu_us(),80);
        assert!(s.candidate("l").unwrap().is_none());
    }
    #[test] fn held_parallel_claim_transfers_only_own_exact_attempt(){
        let t=Temp::new();let(mut a,mut o,mut g,r)=fixture();
        a.scope.agent="agt_0123456789abcdef".into();
        let h=ClaimHold{key:"task-1".into(),mission:"m".into(),agent:a.scope.agent.clone(),
            policy_revision:o.policy_revision,required:a.reservation};
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.hold_claim(h.clone(),r,101).unwrap();drop(s);
        let mut s=DurableDevice::open(&t.0).unwrap();
        for bad in ["m:0123456789abcdeF","m:fedcba9876543210","m2:0123456789abcdef",
            "m:0123456789abcdef:ff","m:0123","m:"]{
            a.scope.mission=bad.into();o.mission=bad.into();g.scope=a.scope.clone();
            assert!(s.begin_held_claim("task-1",a.clone(),b(100,100),&o,&g,r,102).is_err());
            assert_eq!(s.pending_claim(),Some(&h));assert_eq!(s.remaining(),b(100,100));
        }
        a.scope.mission="m:0123456789abcdef".into();o.mission=a.scope.mission.clone();g.scope=a.scope.clone();
        assert!(s.begin_held_claim("other-task",a.clone(),b(100,100),&o,&g,r,102).is_err());
        s.begin_held_claim("task-1",a.clone(),b(100,100),&o,&g,r,103).unwrap();
        assert!(s.pending_claim().is_none());assert_eq!(s.remaining(),b(80,70));drop(s);
        let mut s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.unresolved(),vec![a.clone()]);s.confirm_stopped(&a).unwrap();
        assert_eq!(s.remaining(),b(80,70));
    }
    #[test] fn held_claim_survives_restart_fences_other_work_and_charges_exactly_once(){
        let t=Temp::new();let(a,o,mut g,r)=fixture();
        let h=ClaimHold{key:"task-1".into(),mission:a.scope.mission.clone(),agent:a.scope.agent.clone(),
            policy_revision:o.policy_revision,required:a.reservation};
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        assert!(fs::read(t.0.join("device.state")).unwrap().starts_with(MAGIC));
        s.hold_claim(h.clone(),r,101).unwrap();
        assert!(fs::read(t.0.join("device.state")).unwrap().starts_with(HOLD_MAGIC));
        assert_eq!(s.remaining(),b(100,100));drop(s);
        let mut s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.pending_claim(),Some(&h));assert_eq!(s.new_lease_slots(102).unwrap(),0);
        assert_eq!(s.preview_budget(r,102).unwrap(),b(0,0));
        assert!(matches!(s.register(a.scope.clone(),b(100,100),102),Err(StoreError::Device(DeviceDeny::ClaimHeld))));
        assert!(s.hold_claim(h.clone(),r,102).is_err());
        assert!(s.release_proven_unstarted_claim("wrong",102).is_err());
        assert!(s.begin_held_claim("wrong",a.clone(),b(100,100),&o,&g,r,102).is_err());
        g.allowed=false;
        assert!(s.begin_held_claim("task-1",a.clone(),b(100,100),&o,&g,r,103).is_err());
        assert_eq!(s.pending_claim(),Some(&h));assert_eq!(s.phase(&a.scope.lease),None);
        assert_eq!(s.remaining(),b(100,100));g.allowed=true;
        s.begin_held_claim("task-1",a.clone(),b(100,100),&o,&g,r,104).unwrap();
        assert_eq!(s.pending_claim(),None);assert_eq!(s.remaining(),b(80,70));
        assert!(fs::read(t.0.join("device.state")).unwrap().starts_with(MAGIC));
        drop(s);let mut s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.unresolved(),vec![a.clone()]);
        assert!(s.begin_held_claim("task-1",a.clone(),b(100,100),&o,&g,r,105).is_err());
        s.confirm_stopped(&a).unwrap();assert_eq!(s.remaining(),b(80,70));
    }
    #[test] fn held_claim_never_expires_into_new_work_and_proven_release_is_unspent(){
        let t=Temp::new();let(a,o,_,r)=fixture();
        let h=ClaimHold{key:"task-1".into(),mission:a.scope.mission,agent:a.scope.agent,
            policy_revision:o.policy_revision,required:a.reservation};
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.hold_claim(h.clone(),r,101).unwrap();drop(s);
        let mut s=DurableDevice::open(&t.0).unwrap();
        assert!(s.new_lease_slots(1000).is_err());assert_eq!(s.pending_claim(),Some(&h));
        assert!(s.release_proven_unstarted_claim("task-1",100).is_err());
        s.release_proven_unstarted_claim("task-1",1001).unwrap();
        assert_eq!(s.remaining(),b(100,100));drop(s);
        let s=DurableDevice::open(&t.0).unwrap();assert_eq!(s.pending_claim(),None);
        assert!(s.new_lease_slots(1001).is_err());
    }
    #[test] fn measured_settlement_releases_only_unused_reservation_once(){
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),p(b(100,0)),100,1000,8).unwrap();
        s.hold_claim(ClaimHold{key:"orig".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation},p(a.reservation),p(b(100,0)),sample,sample,101).unwrap();
        s.begin_held_claim("orig",a.clone(),&o,&g,p(a.reservation),p(b(100,0)),sample,sample,102).unwrap();
        assert_eq!(s.remaining_cpu_us(),80);
        assert!(s.finish_after_reap_measured(&a,[1;32],21,103).is_err());
        assert_eq!(s.remaining_cpu_us(),80);
        let c=s.finish_after_reap_measured(&a,[1;32],7,104).unwrap();
        assert_eq!(s.remaining_cpu_us(),93);
        assert!(s.finish_after_reap_measured(&a,[1;32],7,105).is_err());
        drop(s);let mut s=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(s.remaining_cpu_us(),93);assert_eq!(s.candidate("l").unwrap(),Some((c.clone(),7)));
        for _ in 0..2{let proof=s.usage_evidence(&c).unwrap();assert_eq!(proof.used_cpu_us(),7);assert_eq!(s.remaining_cpu_us(),93);}
        assert!(s.finish_after_reap_measured(&a,[1;32],7,106).is_err());
        assert_eq!(s.preview_cpu_us(p(b(100,0)),sample,sample,106).unwrap(),93);
    }
    #[test] fn android_slot_growth_preserves_debit_and_replay_after_restart(){
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),p(b(100,0)),100,1000,1).unwrap();
        s.hold_claim(ClaimHold{key:"old".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation},p(a.reservation),p(b(100,0)),sample,sample,101).unwrap();
        assert!(s.ensure_cpu_lease_slot(20,102).is_err());
        s.begin_held_claim("old",a.clone(),&o,&g,p(a.reservation),p(b(100,0)),sample,sample,102).unwrap();
        assert!(s.ensure_cpu_lease_slot(20,103).is_err());
        let c=s.finish_after_reap(&a,[1;32],7,103).unwrap();
        assert_eq!(s.new_lease_slots(104).unwrap(),0);
        assert!(s.ensure_cpu_lease_slot(81,104).is_err());
        s.ensure_cpu_lease_slot(20,104).unwrap();s.ensure_cpu_lease_slot(20,104).unwrap();
        drop(s);let s=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(s.remaining_cpu_us(),80);assert_eq!(s.new_lease_slots(104).unwrap(),1);
        assert_eq!(s.candidate("l").unwrap(),Some((c,7)));
    }
    #[test] fn renewal_receipt_match_is_exact_order_independent_and_rejects_duplicates(){
        let (a,_,_,_)=fixture();
        let first=Candidate{attempt:a,policy_revision:Some(1),artifact_sha256:[1;32]};
        let mut second=first.clone();second.attempt.scope.lease="second".into();
        let current=vec![first.clone(),second.clone()];
        assert!(day::exact_renewal_candidates(&current,&[second.clone(),first.clone()]));
        assert!(day::exact_renewal_candidates(&[],&[]));
        assert!(!day::exact_renewal_candidates(&current,&[first.clone(),first.clone()]));
        assert!(!day::exact_renewal_candidates(&[first.clone(),first.clone()],&current));
        assert!(!day::exact_renewal_candidates(&current,&[first.clone()]));
        let mut wrong=second.clone();wrong.artifact_sha256=[2;32];
        assert!(!day::exact_renewal_candidates(&current,&[first.clone(),wrong]));
        let mut wrong=second.clone();wrong.attempt.id+=1;
        assert!(!day::exact_renewal_candidates(&current,&[first.clone(),wrong]));
        let mut wrong=second.clone();wrong.policy_revision=Some(2);
        assert!(!day::exact_renewal_candidates(&current,&[first.clone(),wrong]));
        let mut wrong=second.clone();wrong.attempt.scope.lease="foreign".into();
        assert!(!day::exact_renewal_candidates(&current,&[first.clone(),wrong]));
        // Pure matching workload, not an allocation or an increase to device limits.
        let many:Vec<_>=(0..10_000).map(|i|{
            let mut c=first.clone();c.attempt.scope.lease=format!("lease-{}",i);c
        }).collect();
        let mut reversed=many.clone();reversed.reverse();
        assert!(day::exact_renewal_candidates(&many,&reversed));
        reversed[5000].artifact_sha256=[3;32];
        assert!(!day::exact_renewal_candidates(&many,&reversed));
    }
    #[test] fn reconciled_rollover_keeps_original_debit_snapshot_and_lease_tombstone(){
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),p(b(100,0)),100,1000,8).unwrap();
        s.hold_claim(ClaimHold{key:"original_key".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation},p(a.reservation),p(b(100,0)),sample,sample,101).unwrap();
        s.begin_held_claim("original_key",a.clone(),&o,&g,p(a.reservation),p(b(100,0)),sample,sample,102).unwrap();
        let c=s.finish_after_reap(&a,[1;32],7,103).unwrap();
        assert!(s.renew_reconciled_allocation("node",1000,2000,100,1000,&[c.clone()]).is_err()); // no original intent
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:a.reservation,checked_at_ms:104,expires_at_ms:a.scope.expires_at_ms};
        s.dispatch_return_with_uses("l","https://hub.example","a","original_key","fixture",[1;32],30_000,&[],
            |_|Some((binding.clone(),g.clone(),104)),|path|{
                let mut i=path.as_os_str().to_os_string();i.push(".intent");
                OpenOptions::new().write(true).create_new(true).mode(0o600).open(PathBuf::from(i)).unwrap();
            }).unwrap();
        let old=fs::read(t.0.join("device.state")).unwrap();
        assert!(s.renew_reconciled_allocation("node",1000,2000,100,1000,&[]).is_err());
        assert!(s.renew_reconciled_allocation("node",1000,2000,101,1000,&[c.clone()]).is_err());
        // Fixture stands for exact authenticated positive receipt supplied by adapter.
        s.renew_reconciled_allocation("node",1000,2000,100,1000,&[c.clone()]).unwrap();
        drop(s);let s=CpuTimeDevice::open(&t.0).unwrap();
        assert!(s.matches_allocated_day(1000,2000,100));assert_eq!(s.remaining_cpu_us(),100);
        assert_eq!(s.recovery_candidates().unwrap(),vec![c.clone()]);
        assert!(s.recovery_candidates_since(Some(s.starts_at_ms())).unwrap().is_empty());
        assert_eq!(s.candidate("l").unwrap(),Some((c,7)));assert_eq!(s.new_lease_slots(1000).unwrap(),8);
        assert_eq!(fs::read(t.0.join("cpu-window-100-1000.state")).unwrap(),old);
    }
    #[test] fn untouched_window_renewal_is_atomic_and_preserves_allocation(){
        let t=Temp::new();
        let p=ProfiledBudget{profile:CPU_TIME_US_V1,budget:b(100,0)};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),p,100,200,8).unwrap();
        for (node,start,end,cap,now) in [("other",200,300,100,200),("node",199,300,100,200),("node",200,300,101,200),("node",200,300,100,199),("node",200,300,100,300)]{
            assert!(s.renew_unused_allocation(node,start,end,cap,now).is_err());
        }
        assert!(s.matches_allocated_day(100,200,100));
        s.renew_unused_allocation("node",200,300,100,210).unwrap();
        drop(s);
        let s=CpuTimeDevice::open(&t.0).unwrap();
        assert!(s.matches_allocated_day(200,300,100));
        assert_eq!(s.remaining_cpu_us(),100);
        assert!(s.new_lease_slots(209).is_err());
        assert_eq!(s.new_lease_slots(210).unwrap(),8);
    }
    #[test] fn proven_stopped_lease_blocks_new_work_until_expiry_and_rolls_without_refund(){
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let p=|budget|ProfiledBudget{profile:CPU_TIME_US_V1,budget};
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),p(b(100,0)),100,1000,8).unwrap();
        s.hold_claim(ClaimHold{key:"orig".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation},p(a.reservation),p(b(100,0)),sample,sample,101).unwrap();
        s.begin_held_claim("orig",a.clone(),&o,&g,p(a.reservation),p(b(100,0)),sample,sample,102).unwrap();
        assert!(s.renew_reconciled_allocation("node",1000,2000,100,1000,&[]).is_err());
        s.confirm_stopped(&a).unwrap();
        assert!(s.has_unexpired_stopped_lease(103).unwrap());
        // The other end: the Hub takes the lease back. Free at once, durable, nothing refunded.
        {let u=Temp::new();for f in fs::read_dir(&t.0).unwrap(){let f=f.unwrap();fs::copy(f.path(),u.0.join(f.file_name())).unwrap();}
         let mut g=CpuTimeDevice::open(&u.0).unwrap();
         assert!(g.lease_given_back("other",103).is_err()&&g.lease_given_back("l",1).is_err()&&g.has_unexpired_stopped_lease(103).unwrap());
         g.lease_given_back("l",103).unwrap();drop(g);let mut g=CpuTimeDevice::open(&u.0).unwrap();
         assert!(!g.has_unexpired_stopped_lease(103).unwrap()&&g.ensure_cpu_lease_slot(20,103).is_ok());
         assert_eq!(g.remaining_cpu_us(),80);assert!(g.0.window.leases.contains_key("l"),"it can not run again under this lease");}
        assert!(s.ensure_cpu_lease_slot(20,103).is_err());
        assert_eq!(s.remaining_cpu_us(),80);
        drop(s);let mut s=CpuTimeDevice::open(&t.0).unwrap();
        assert!(s.has_unexpired_stopped_lease(999).unwrap());
        assert!(!s.has_unexpired_stopped_lease(1000).unwrap());
        let old=fs::read(t.0.join("device.state")).unwrap();
        s.renew_reconciled_allocation("node",1000,2000,100,1000,&[]).unwrap();
        drop(s);let s=CpuTimeDevice::open(&t.0).unwrap();
        assert!(s.matches_allocated_day(1000,2000,100));
        assert!(s.candidate("l").unwrap().is_none());
        assert_eq!(s.remaining_cpu_us(),100);
        assert_eq!(fs::read(t.0.join("cpu-window-100-1000.state")).unwrap(),old);
        assert!(s.0.window.interrupted_attempt(&a));
    }
    #[test] fn fresh_owner_policy_changes_only_future_unused_period(){
        let t=Temp::new();
        let p=ProfiledBudget{profile:CPU_TIME_US_V1,budget:b(100,0)};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),p,100,200,8).unwrap();
        assert!(s.renew_unused_allocation_policy("node",100,200,200,150,true).is_err());
        assert!(s.renew_unused_allocation_policy("node",200,300,200,200,false).is_err());
        s.renew_unused_allocation_policy("node",200,300,200,200,true).unwrap();
        drop(s);let s=CpuTimeDevice::open(&t.0).unwrap();
        assert!(s.matches_allocated_day(200,300,200));
    }
    #[test] fn previously_held_window_cannot_renew_even_after_proven_unstarted_release(){
        let t=Temp::new();
        let p=|n|ProfiledBudget{profile:CPU_TIME_US_V1,budget:b(n,0)};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),p(100),100,200,8).unwrap();
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:Resources{compute:Some(Observation{
            availability:Availability::Available(100),observed_at_ms:100,expires_at_ms:200}),ai:None}};
        s.hold_claim(ClaimHold{key:"old".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:b(10,0)},p(10),p(100),sample,sample,101).unwrap();
        assert!(s.renew_unused_allocation("node",200,300,100,200).is_err());
        s.0.release_proven_unstarted_claim("old",102).unwrap();
        assert!(s.renew_unused_allocation("node",200,300,100,200).is_err());
        assert_eq!(s.remaining_cpu_us(),100);
    }
    #[test] fn new_lease_slots_are_durable_read_only_and_never_refunded(){
        let t=Temp::new();let(a,_,_,_)=fixture();
        let mut s=DurableDevice::create(&t.0,DeviceWindow::new("node".into(),b(100,100),100,1000,1).unwrap()).unwrap();
        assert_eq!(s.new_lease_slots(100).unwrap(),1);
        assert!(matches!(s.new_lease_slots(99),Err(StoreError::Device(DeviceDeny::ClockRegression))));
        assert!(matches!(s.new_lease_slots(1000),Err(StoreError::Device(DeviceDeny::WindowExpired))));
        let before=fs::read(t.0.join("device.state")).unwrap();
        assert_eq!(s.new_lease_slots(200).unwrap(),1);
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),before);
        s.register(a.scope.clone(),b(100,100),101).unwrap();
        assert_eq!(s.new_lease_slots(101).unwrap(),0);
        s.revoke(&a.scope.lease).unwrap();drop(s);
        let s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.new_lease_slots(102).unwrap(),0);
        assert_eq!(s.remaining(),b(100,100));
    }
    #[test] fn preview_budget_survives_restart_without_refill(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        let before=s.preview_budget(r,100).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();
        s.begin(a.clone(),&o,&g,r,101).unwrap();
        drop(s);let mut s=DurableDevice::open(&t.0).unwrap();
        assert!(matches!(s.preview_budget(r,102),Err(StoreError::RecoveryRequired)));
        s.confirm_stopped(&a).unwrap();
        let expected=b(before.compute_units-20,before.ai_tokens-30);
        assert_eq!(s.preview_budget(r,102).unwrap(),expected);
        drop(s);let s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.preview_budget(r,103).unwrap(),expected);
        assert_eq!(s.remaining(),b(80,70));
    }
    #[test] fn restart_preserves_charge_and_fences_uncertain_worker(){
        let t=Temp::new();let(mut a,o,g,r)=fixture();
        {let mut s=DurableDevice::create(&t.0,w()).unwrap();s.register(a.scope.clone(),b(100,100),100).unwrap();s.begin(a.clone(),&o,&g,r,101).unwrap();}
        let mut s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.remaining(),b(80,70));assert_eq!(s.unresolved(),vec![a.clone()]);
        assert!(matches!(s.finish(&a,[1;32],102),Err(StoreError::RecoveryRequired)));
        assert!(matches!(s.begin(a.clone(),&o,&g,r,102),Err(StoreError::RecoveryRequired)));
        let mut wrong=a.clone();wrong.id=2;assert!(s.confirm_stopped(&wrong).is_err());
        s.confirm_stopped(&a).unwrap();
        assert!(matches!(s.begin(a.clone(),&o,&g,r,102),Err(StoreError::Device(DeviceDeny::Admission(AdmissionDeny::Core(Deny::Replay))))));
        a.id=2;s.begin(a.clone(),&o,&g,r,103).unwrap();s.finish(&a,[1;32],104).unwrap();
        drop(s);let mut s=DurableDevice::open(&t.0).unwrap();assert_eq!(s.remaining(),b(60,40));assert_eq!(s.phase("l"),Some(Phase::Candidate));
        assert_eq!(s.candidate("l").unwrap(),Some(Candidate{attempt:a,policy_revision:Some(1),artifact_sha256:[1;32]}));
        s.revoke("l").unwrap();drop(s);
        assert_eq!(DurableDevice::open(&t.0).unwrap().candidate("l").unwrap(),None);
    }
    // Real OS process kill, not just drop/re-open in the same process.
    #[test] fn subprocess_fixture(){
        let Some(dir)=std::env::var_os("AEGIS_NODE_TEST_CHILD_DIR") else{return};
        let dir=PathBuf::from(dir);let(a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&dir,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();
        s.begin(a,&o,&g,r,101).unwrap();
        fs::write(dir.join("child.ready"),b"persisted").unwrap();
        loop {std::thread::park()}
    }
    #[test] fn killed_supervisor_releases_lock_but_never_restores_reservation(){
        use std::process::{Child,Command,Stdio};
        use std::time::{Duration,Instant};
        struct Guard(Child);
        impl Drop for Guard{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
        let t=Temp::new();let(a,o,g,r)=fixture();
        let mut child=Guard(Command::new(std::env::current_exe().unwrap())
            .args(["--exact","device::store::tests::subprocess_fixture","--nocapture"])
            .env("AEGIS_NODE_TEST_CHILD_DIR",&t.0).stdin(Stdio::null())
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
        let until=Instant::now()+Duration::from_secs(10);
        while !t.0.join("child.ready").exists(){
            assert!(child.0.try_wait().unwrap().is_none(),"fixture exited before commit");
            assert!(Instant::now()<until,"fixture did not commit");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Locked)));
        child.0.kill().unwrap();assert!(!child.0.wait().unwrap().success());drop(child);
        let mut s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.remaining(),b(80,70));assert_eq!(s.unresolved(),vec![a.clone()]);
        assert!(matches!(s.begin(a.clone(),&o,&g,r,102),Err(StoreError::RecoveryRequired)));
        s.confirm_stopped(&a).unwrap();assert_eq!(s.remaining(),b(80,70));
        assert!(matches!(s.begin(a,&o,&g,r,102),Err(StoreError::Device(DeviceDeny::Admission(AdmissionDeny::Core(Deny::Replay))))));
    }

    #[test] fn exact_persisted_return_is_immutable(){
        let t=Temp::new();let(a,o,mut g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();s.begin(a.clone(),&o,&g,r,101).unwrap();
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:b(20,30),checked_at_ms:102,expires_at_ms:1000};
        let d=[1;32];
        assert!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,103,30).is_err());
        s.finish(&a,d,102).unwrap();
        assert!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",[2;32],103,30).is_err());
        g.allowed=false;
        assert!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,103,30).is_err());
        g.allowed=true;
        let p=s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,103,30).unwrap();
        let bytes=fs::read_to_string(&p).unwrap();
        assert!(bytes.contains("\"retry_key\":\"retry_key\""));
        assert!(bytes.contains("\"required\":{\"compute_units\":20,\"ai_tokens\":30}"));
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode()&0o777,0o600);
        drop(s);let mut s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,104,30).unwrap(),p);
        assert!(s.spool_return(&binding,&g,"https://example.invalid","agent","changed_key","abc",d,104,30).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(),bytes);
        s.revoke("l").unwrap();
        assert!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,104,30).is_err());
    }

    #[test] fn declared_uses_are_bound_to_immutable_candidate_bytes(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();s.begin(a.clone(),&o,&g,r,101).unwrap();
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:b(20,30),checked_at_ms:102,expires_at_ms:1000};
        let d=[1;32];s.finish(&a,d,102).unwrap();
        let u=ArtifactUse{artifact_id:"part-a".into(),sha256:"ab".repeat(32)};
        let mut bad=u.clone();bad.sha256="AB".repeat(32);
        assert!(s.spool_return_with_uses(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,103,30,&[bad]).is_err());
        assert!(!valid_artifact_uses(&[u.clone(),u.clone()]));
        let p=s.spool_return_with_uses(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,103,30,&[u.clone()]).unwrap();
        let bytes=fs::read_to_string(&p).unwrap();
        assert!(bytes.contains("\"uses\":[{\"artifact_id\":\"part-a\",\"sha256\":"));
        drop(s);let s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.spool_return_with_uses(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,104,30,&[u.clone()]).unwrap(),p);
        assert!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,104,30).is_err());
        let mut changed=u;changed.sha256="cd".repeat(32);
        assert!(s.spool_return_with_uses(&binding,&g,"https://example.invalid","agent","retry_key","abc",d,104,30,&[changed]).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(),bytes);
    }
    #[test] fn reopen_for_revision_survives_restart_and_keeps_charge_and_ids(){
        let t=Temp::new();let(mut a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();s.begin(a.clone(),&o,&g,r,101).unwrap();
        let c=s.finish(&a,[1;32],102).unwrap();assert_eq!(s.remaining(),b(80,70));
        let mut other=c.clone();other.artifact_sha256=[9;32];
        assert!(s.reopen_for_revision(&other,103).is_err(),"another candidate");
        s.reopen_for_revision(&c,103).unwrap();
        assert_eq!(s.phase("l"),Some(Phase::Ready));assert_eq!(s.candidate("l").unwrap(),None);assert_eq!(s.remaining(),b(80,70),"no refund");
        drop(s);let mut s=DurableDevice::open(&t.0).unwrap();
        assert_eq!(s.phase("l"),Some(Phase::Ready));assert_eq!(s.remaining(),b(80,70));assert_eq!(s.candidate("l").unwrap(),None);
        assert!(matches!(s.begin(a.clone(),&o,&g,r,104),Err(StoreError::Device(DeviceDeny::Admission(AdmissionDeny::Core(Deny::Replay))))),"id == last_id");
        a.id=2;s.begin(a.clone(),&o,&g,r,105).unwrap();assert_eq!(s.remaining(),b(60,40),"the revision attempt is charged");
        assert!(s.reopen_for_revision(&c,106).is_err(),"Running is refused");
        s.finish(&a,[2;32],106).unwrap();drop(s);
        let s=DurableDevice::open(&t.0).unwrap();assert_eq!(s.phase("l"),Some(Phase::Candidate));
    }
    #[test] fn recovery_path_is_derived_from_persisted_attempt_and_requires_original_intent(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();s.begin(a.clone(),&o,&g,r,101).unwrap();
        let digest=[1;32];let c=s.finish(&a,digest,102).unwrap();
        assert!(s.recovery_path(&c).unwrap().is_none());
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:b(20,30),checked_at_ms:102,expires_at_ms:1000};
        let p=s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",digest,103,30).unwrap();
        assert!(s.recovery_path(&c).unwrap().is_none());
        let mut i=p.as_os_str().to_os_string();i.push(".intent");let i=PathBuf::from(i);
        let mut receipt=p.as_os_str().to_os_string();receipt.push(".receipt");let receipt=PathBuf::from(receipt);
        let marker=|path:&Path|{OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();};
        marker(&receipt);assert!(matches!(s.recovery_path(&c),Err(StoreError::RecoveryRequired)));
        fs::remove_file(&receipt).unwrap();marker(&i);drop(s);
        let s=DurableDevice::open(&t.0).unwrap();assert_eq!(s.recovery_path(&c).unwrap(),Some(p.clone()));
        let mut wrong=c.clone();wrong.attempt.id+=1;assert!(s.recovery_path(&wrong).is_err());
        let mut wrong=c.clone();wrong.artifact_sha256=[2;32];assert!(s.recovery_path(&wrong).is_err());
        let moved=p.with_extension("saved");fs::rename(&p,&moved).unwrap();
        assert!(matches!(s.recovery_path(&c),Err(StoreError::RecoveryRequired)));
        std::os::unix::fs::symlink(&moved,&p).unwrap();assert!(s.recovery_path(&c).is_err());fs::remove_file(&p).unwrap();
        fs::hard_link(&moved,&p).unwrap();assert!(s.recovery_path(&c).is_err());fs::remove_file(&p).unwrap();
        fs::rename(&moved,&p).unwrap();assert_eq!(s.recovery_path(&c).unwrap(),Some(p));
        assert_eq!(s.remaining(),b(80,70));
    }
    #[test] fn exact_return_recovers_complete_unpublished_temp_without_relabeling(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();
        s.begin(a.clone(),&o,&g,r,101).unwrap();
        let digest=[1;32];s.finish(&a,digest,102).unwrap();
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:b(20,30),checked_at_ms:102,expires_at_ms:1000};
        let publish=|store:&DurableDevice,key:&str,now:u64|store.spool_return(&binding,&g,
            "https://example.invalid","agent",key,"abc",digest,now,30);
        let p=publish(&s,"retry_key",103).unwrap();
        let bytes=fs::read(&p).unwrap();
        let next=p.with_extension("next");
        // Model a crash before the canonical rename.
        fs::rename(&p,&next).unwrap();drop(s);
        let s=DurableDevice::open(&t.0).unwrap();
        assert!(publish(&s,"other_key",104).is_err());assert!(!p.exists());
        assert_eq!(publish(&s,"retry_key",104).unwrap(),p);
        assert_eq!(fs::read(&p).unwrap(),bytes);assert!(!next.exists());
        // No reconstruction when the candidate is missing but a journal exists.
        fs::rename(&p,&next).unwrap();
        let mut marker=p.as_os_str().to_os_string();marker.push(".intent");
        let marker=PathBuf::from(marker);
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(&marker).unwrap();
        assert!(publish(&s,"retry_key",105).is_err());assert!(!p.exists());
        fs::remove_file(marker).unwrap();
        // A partial temp is not an authorization to overwrite.
        fs::write(&next,b"partial").unwrap();
        assert!(publish(&s,"retry_key",105).is_err());
        assert_eq!(fs::read(&next).unwrap(),b"partial");assert!(!p.exists());
    }
    #[test] fn return_is_fenced_by_device_window_and_persisted_clock(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,DeviceWindow::new("node".into(),b(100,100),100,110,10).unwrap()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();s.begin(a.clone(),&o,&g,r,101).unwrap();
        let digest=[1;32];s.finish(&a,digest,105).unwrap();
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:b(20,30),checked_at_ms:102,expires_at_ms:1000};
        for now in [104,110]{
            assert!(matches!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",digest,now,30),Err(StoreError::ReturnDenied)));
        }
        assert!(s.spool_return(&binding,&g,"https://example.invalid","agent","retry_key","abc",digest,106,30).is_ok());
    }
    #[test] fn dispatch_requires_fresh_local_and_hub_authority_after_spooling(){
        let t=Temp::new();let(a,o,g,r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();
        s.begin(a.clone(),&o,&g,r,101).unwrap();
        let d=[1;32];s.finish(&a,d,102).unwrap();
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:b(20,30),checked_at_ms:102,expires_at_ms:1000};
        for case in 0..5{
            let mut n=0;
            let result=s.dispatch_return("l","https://example.invalid","agent","retry_key","abc",d,30,|_|{
                n+=1;
                let(mut b,mut grant,mut now)=(binding.clone(),g.clone(),103);
                if n==2{match case{
                    0=>return None,
                    1=>grant.allowed=false,
                    2=>b.policy_revision+=1,
                    3=>now=132,
                    _=>now=102,
                }}
                Some((b,grant,now))
            },|_|panic!("denied authorization must not invoke transport"));
            assert!(matches!(result,Err(StoreError::ReturnDenied)));assert_eq!(n,2);
        }
        let mut calls=0;
        let result=s.dispatch_return("l","https://example.invalid","agent","retry_key","abc",d,30,
            |_|Some((binding.clone(),g.clone(),104)),|path|{
                calls+=1;
                let mut marker=path.as_os_str().to_os_string();marker.push(".intent");
                OpenOptions::new().write(true).create_new(true).mode(0o600).open(PathBuf::from(marker)).unwrap();
                "uncertain"
            }).unwrap();
        assert_eq!(calls,1);assert_eq!(result,"uncertain");
        assert!(matches!(s.dispatch_return("l","https://example.invalid","agent","retry_key","abc",d,30,
            |_|Some((binding.clone(),g.clone(),105)),|_|panic!("uncertain must reconcile")),
            Err(StoreError::RecoveryRequired)));
    }
    #[test] fn lock_error_does_not_disguise_os_failure_as_contention(){
        use std::fs::TryLockError;
        assert!(matches!(lock_error(TryLockError::WouldBlock),StoreError::Locked));
        let e=lock_error(TryLockError::Error(std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
        assert_eq!(LedgerOpenFailure::from_store(&e),LedgerOpenFailure::IoPermission);
        let e=lock_error(TryLockError::Error(std::io::Error::from(std::io::ErrorKind::Unsupported)));
        assert_eq!(LedgerOpenFailure::from_store(&e),LedgerOpenFailure::IoUnsupported);
        #[cfg(any(target_os="linux",target_os="android"))]
        for (errno,kind) in [(37,LedgerOpenFailure::IoNoLocks),(9,LedgerOpenFailure::IoBadFd),
            (38,LedgerOpenFailure::IoUnsupported),(95,LedgerOpenFailure::IoUnsupported)]{
            let e=lock_error(TryLockError::Error(std::io::Error::from_raw_os_error(errno)));
            assert_eq!(LedgerOpenFailure::from_store(&e),kind);
        }
    }
    #[cfg(any(target_os="linux",target_os="android"))]
    #[test] fn self_holder_requires_exact_flock_pid_and_write(){
        assert!(own_flock_record("lock: 1: FLOCK ADVISORY WRITE 12 00:01:33 0 EOF",12));
        assert!(!own_flock_record("lock: 1: FLOCK ADVISORY WRITE 13 00:01:33 0 EOF",12));
        assert!(!own_flock_record("lock: 1: POSIX ADVISORY WRITE 12 00:01:33 0 EOF",12));
        assert!(!own_flock_record("lock: 1: FLOCK ADVISORY READ 12 00:01:33 0 EOF",12));
        let t=Temp::new();let s=DurableDevice::create(&t.0,w()).unwrap();
        let second=File::open(t.0.join("device.lock")).unwrap();
        // Kernel evidence is optional on constrained Android/procfs. On
        // an ordinary Linux test host, check it when fdinfo is readable.
        use std::os::fd::AsRawFd;
        let info=fs::read_to_string(format!("/proc/self/fdinfo/{}",s._lock.0.as_raw_fd()));
        if info.ok().is_some_and(|raw|own_flock_record(&raw,std::process::id())){
            assert!(self_holds_lock(&second));
        }
        drop(s);assert!(!self_holds_lock(&second));
    }
    #[test] fn failed_decode_and_profile_release_original_lock(){
        let t=Temp::new();let s=DurableDevice::create(&t.0,w()).unwrap();drop(s);
        let path=t.0.join("device.state");let before=fs::read(&path).unwrap();
        assert!(matches!(CpuTimeDevice::open_diagnostic(&t.0),Err(LedgerOpenFailure::Profile)));
        assert!(DurableDevice::open(&t.0).is_ok());
        fs::write(&path,b"invalid").unwrap();
        for _ in 0..2{assert!(matches!(CpuTimeDevice::open_diagnostic(&t.0),Err(LedgerOpenFailure::Decode)));}
        assert_eq!(fs::read(&path).unwrap(),b"invalid");
        // Test fixture restores original bytes; production never rewrites
        // a corrupt ledger as a diagnostic or lock remedy.
        fs::write(&path,&before).unwrap();
        assert!(DurableDevice::open(&t.0).is_ok());
    }
    // Run this exact test binary on an Android target via adb in an
    // authorized test environment. Cross compilation alone is NOT a pass.
    #[cfg(any(target_os="linux",target_os="android"))]
    #[test] fn failed_init_marker_archive_is_one_shot_and_preserves_inode(){
        use std::os::unix::fs::MetadataExt;
        let t=Temp::new();let lock=t.0.join("device.lock");
        let marker=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&lock).unwrap();
        let inode=marker.metadata().unwrap().ino();let node="nod_1111111111111111";
        let budget=ProfiledBudget{profile:CPU_TIME_US_V1,budget:b(100,0)};
        try_exclusive(&marker).unwrap();
        assert!(matches!(CpuTimeDevice::archive_failed_init_marker(&t.0,node,123),Err(StoreError::Locked)));
        release_exclusive(&marker).unwrap();drop(marker);
        CpuTimeDevice::archive_failed_init_marker(&t.0,node,123).unwrap();
        let pending=t.0.join(format!("device.lock.never-initialized-{node}-123.pending"));
        assert_eq!(fs::metadata(&pending).unwrap().ino(),inode);
        assert!(CpuTimeDevice::initialize_repaired_marker(&t.0,"nod_2222222222222222",budget,100,200,8).is_err());
        let device=CpuTimeDevice::initialize_repaired_marker(&t.0,node,budget,100,200,8).unwrap().unwrap();
        let used=t.0.join(format!("device.lock.never-initialized-{node}-123.used"));
        assert_eq!(fs::metadata(&used).unwrap().ino(),inode);
        assert!(!pending.exists());assert_eq!(device.remaining_cpu_us(),100);drop(device);
        let state=fs::read(t.0.join("device.state")).unwrap();
        assert!(CpuTimeDevice::archive_failed_init_marker(&t.0,node,124).is_err());
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),state);
        // Simulate missing canonical data in a test fixture only.
        fs::remove_file(t.0.join("device.state")).unwrap();fs::remove_file(lock).unwrap();
        assert!(CpuTimeDevice::initialize_repaired_marker(&t.0,node,budget,100,200,8).unwrap().is_none());
        assert!(CpuTimeDevice::open(&t.0).is_err());
        assert_eq!(fs::metadata(used).unwrap().ino(),inode);
    }
    #[cfg(any(target_os="linux",target_os="android"))]
    #[test] fn failed_init_marker_refuses_state_staging_extra_or_nonempty(){
        for extra in ["device.state","device.next","receipt"]{
            let t=Temp::new();let lock=t.0.join("device.lock");
            OpenOptions::new().write(true).create_new(true).mode(0o600).open(&lock).unwrap();
            fs::write(t.0.join(extra),b"preserve").unwrap();
            assert!(CpuTimeDevice::archive_failed_init_marker(&t.0,"nod_1111111111111111",123).is_err());
            assert!(lock.exists());assert_eq!(fs::read(t.0.join(extra)).unwrap(),b"preserve");
        }
        let t=Temp::new();let lock=t.0.join("device.lock");
        let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&lock).unwrap();
        f.write_all(b"not our empty marker").unwrap();
        assert!(CpuTimeDevice::archive_failed_init_marker(&t.0,"nod_1111111111111111",123).is_err());
        assert_eq!(fs::read(lock).unwrap(),b"not our empty marker");
    }
    #[cfg(any(target_os="linux",target_os="android"))]
    #[test] fn native_flock_roundtrip_preserves_cpu_ledger(){
        use std::os::unix::fs::MetadataExt;
        let t=Temp::new();
        let budget=ProfiledBudget{profile:CPU_TIME_US_V1,budget:b(100,0)};
        let owner=CpuTimeDevice::create(&t.0,"node".into(),budget,100,200,8).unwrap();
        let lock=t.0.join("device.lock");let state=t.0.join("device.state");
        let inode=fs::metadata(&lock).unwrap().ino();let bytes=fs::read(&state).unwrap();
        assert!(matches!(CpuTimeDevice::open(&t.0),Err(StoreError::Locked)));
        drop(owner);
        let reopened=CpuTimeDevice::open(&t.0).unwrap();
        assert_eq!(reopened.remaining_cpu_us(),100);
        assert!(matches!(CpuTimeDevice::open(&t.0),Err(StoreError::Locked)));
        drop(reopened);
        assert!(CpuTimeDevice::open(&t.0).is_ok());
        assert_eq!(fs::metadata(&lock).unwrap().ino(),inode);
        assert_eq!(fs::read(&state).unwrap(),bytes);
    }
    #[test] fn exclusive_lock_and_no_reset(){
        let t=Temp::new();let s=DurableDevice::create(&t.0,w()).unwrap();
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Locked)));
        drop(s);assert!(matches!(DurableDevice::create(&t.0,w()),Err(StoreError::Exists)));
        assert!(DurableDevice::open(&t.0).is_ok());
    }
    #[test] fn owner_drop_releases_lock_even_with_transient_inherited_description(){
        let t=Temp::new();let s=DurableDevice::create(&t.0,w()).unwrap();
        // dup models the same open file description that a fork inherits
        // before close-on-exec. No process, sleeps or timing assumptions.
        let inherited=s._lock.0.try_clone().unwrap();
        let before=fs::read(t.0.join("device.state")).unwrap();
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Locked)));
        drop(s);
        let new_owner=DurableDevice::open(&t.0).unwrap();
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),before);
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Locked)));
        drop(inherited);
        // Closing the old description must not release the new owner's lock.
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Locked)));
        drop(new_owner);
        assert!(DurableDevice::open(&t.0).is_ok());
    }
    #[test] fn corrupted_or_missing_snapshot_never_resets(){
        let t=Temp::new();let s=DurableDevice::create(&t.0,w()).unwrap();drop(s);
        let path=t.0.join("device.state");let mut bytes=fs::read(&path).unwrap();bytes[10]^=1;fs::write(&path,bytes).unwrap();
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Corrupt)));
        assert!(matches!(DurableDevice::create(&t.0,w()),Err(StoreError::Exists)));
        fs::remove_file(path).unwrap();
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Missing)));
        assert!(matches!(DurableDevice::create(&t.0,w()),Err(StoreError::Exists)));
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(t.0.join("device.next")).unwrap();
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Missing)));
        assert!(matches!(DurableDevice::create(&t.0,w()),Err(StoreError::Exists)));
    }
    #[test] fn orphaned_initialization_marker_never_refills(){
        let t=Temp::new();
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(t.0.join("device.lock")).unwrap();
        assert!(matches!(DurableDevice::create(&t.0,w()),Err(StoreError::Exists)));
        assert!(matches!(DurableDevice::open(&t.0),Err(StoreError::Missing)));
    }
    #[test] fn persistence_failure_poisoned_and_no_launch_permission(){
        let t=Temp::new();let(a,o,g,r)=fixture();let mut s=DurableDevice::create(&t.0,w()).unwrap();
        s.register(a.scope.clone(),b(100,100),100).unwrap();
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(t.0.join("device.next")).unwrap();
        assert!(matches!(s.begin(a.clone(),&o,&g,r,101),Err(StoreError::Io(_))));
        assert!(matches!(s.begin(a,&o,&g,r,102),Err(StoreError::Poisoned)));
        drop(s);let s=DurableDevice::open(&t.0).unwrap();assert_eq!(s.remaining(),b(100,100));assert!(s.unresolved().is_empty());
    }
    #[test] fn denied_sample_narrowing_is_durable(){
        let t=Temp::new();let(a,o,mut g,mut r)=fixture();
        let mut s=DurableDevice::create(&t.0,w()).unwrap();s.register(a.scope.clone(),b(100,100),100).unwrap();
        r.ai.as_mut().unwrap().availability=Availability::Available(10);g.allowed=false;
        assert!(s.begin(a.clone(),&o,&g,r,101).is_err());drop(s);
        let mut s=DurableDevice::open(&t.0).unwrap();g.allowed=true;r.ai.as_mut().unwrap().observed_at_ms=102;
        r.ai.as_mut().unwrap().availability=Availability::Available(100);
        assert!(matches!(s.begin(a,&o,&g,r,102),Err(StoreError::Device(DeviceDeny::Admission(AdmissionDeny::Insufficient(Dimension::Ai))))));
        assert_eq!(s.remaining(),b(100,100));
    }
    const DAY:u64=86_400_000;
    const DAY10:u64=10*DAY;
    fn profiled(n:u64)->ProfiledBudget<'static>{ProfiledBudget{profile:CPU_TIME_US_V1,budget:b(n,0)}}
    // One receipted unit in the window: a candidate with its original staged
    // return bytes, exactly as the adapter leaves them.
    fn one_returned_unit(s:&mut CpuTimeDevice,a:&Attempt,o:&MissionOffer,g:&AdmissionGrant,
        sample:ProfiledResources<'_>,key:&str)->Candidate{
        let a=(*a).clone();let g=(*g).clone();
        s.hold_claim(ClaimHold{key:key.into(),mission:"m".into(),agent:"a".into(),policy_revision:1,
            required:a.reservation},profiled(a.reservation.compute_units),profiled(g.owner_limit.compute_units),sample,sample,101).unwrap();
        s.begin_held_claim(key,a.clone(),o,&g,profiled(a.reservation.compute_units),
            profiled(g.owner_limit.compute_units),sample,sample,102).unwrap();
        let c=s.finish_after_reap(&a,[1;32],7,103).unwrap();
        let binding=crate::hub_binding::HubBinding{issue_id:"m".into(),agent_id:"a".into(),lease_id:"l".into(),
            policy_revision:1,required:a.reservation,checked_at_ms:104,expires_at_ms:a.scope.expires_at_ms};
        s.dispatch_return_with_uses("l","https://hub.example","a","original_key","fixture",[1;32],30_000,&[],
            |_|Some((binding.clone(),g.clone(),104)),|path|{
                let mut intent=path.as_os_str().to_os_string();intent.push(".intent");
                OpenOptions::new().write(true).create_new(true).mode(0o600).open(PathBuf::from(intent)).unwrap();
            }).unwrap();
        c
    }
    fn archives(dir:&Path)->Vec<String>{
        let mut out:Vec<String>=fs::read_dir(dir).unwrap().flatten().map(|e|e.file_name().to_string_lossy().into_owned())
            .filter(|n|n.starts_with("cpu-window-")).collect();
        out.sort();out
    }
    #[test] fn day_window_adopts_an_old_ledger_once_and_keeps_history(){
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        // What Connect made on an old installation: one 30-day window, one slot.
        let old_end=DAY10+30*DAY;
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(100),100,old_end,1).unwrap();
        let c=one_returned_unit(&mut s,&a,&o,&g,sample,"k");
        let old=fs::read(t.0.join("device.state")).unwrap();
        // An unreturned result never opens the day.
        assert_eq!(s.open_day_allocation(DAY10+1,DAY10+DAY,100,&[]).unwrap(),DayOutcome::Waiting);
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),old);
        // The exact receipt adopts the day. The window was last used ten days ago, so the day is whole.
        assert_eq!(s.open_day_allocation(DAY10+1,DAY10+DAY,100,&[c.clone()]).unwrap(),DayOutcome::Open);
        assert_eq!(s.remaining_cpu_us(),100);
        assert_eq!(s.0.window.starts_at_ms,DAY10);
        assert_eq!(s.0.window.expires_at_ms,DAY10+DAY);
        assert_eq!(s.0.window.max_leases,2);
        assert_eq!(s.new_lease_slots(DAY10+1).unwrap(),1);
        assert_eq!(s.candidate("l").unwrap(),Some((c.clone(),7)));
        // The old debit snapshot is preserved exactly, once.
        assert_eq!(archives(&t.0),vec![format!("cpu-window-100-{old_end}.state")]);
        assert_eq!(fs::read(t.0.join(format!("cpu-window-100-{old_end}.state"))).unwrap(),old);
        let opened=fs::read(t.0.join("device.state")).unwrap();
        // A second Start in the same day is the same window, not a second one.
        assert_eq!(s.open_day_allocation(DAY10+DAY/2,DAY10+DAY,100,&[c.clone()]).unwrap(),DayOutcome::Open);
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),opened);
        assert_eq!(archives(&t.0).len(),1);
        // The clock going back opens nothing.
        assert_eq!(s.open_day_allocation(DAY10,DAY10+DAY,100,&[c.clone()]).unwrap(),DayOutcome::Refused);
    }
    #[test] fn day_window_is_one_per_day_and_a_used_day_waits() {
        let t=Temp::new();
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(20),DAY10,DAY10+DAY,1).unwrap();
        assert_eq!(s.open_day_allocation(DAY10+1,DAY10+DAY,20,&[]).unwrap(),DayOutcome::Open);
        let opened=fs::read(t.0.join("device.state")).unwrap();
        assert_eq!(s.open_day_allocation(DAY10+2,DAY10+DAY,20,&[]).unwrap(),DayOutcome::Open);
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),opened);
        assert!(archives(&t.0).is_empty());
        // Used up: said, and asked again only at the next UTC day.
        s.0.window.remaining.compute_units=0;s.0.persist().unwrap();
        assert_eq!(s.open_day_allocation(DAY10+5,DAY10+DAY,20,&[]).unwrap(),
            DayOutcome::UsedUp{retry_at_ms:DAY10+DAY});
        assert_eq!(s.open_day_allocation(DAY10+DAY,DAY10+2*DAY,20,&[]).unwrap(),DayOutcome::Open);
        assert_eq!(s.remaining_cpu_us(),20);
        assert_eq!(archives(&t.0),vec![format!("cpu-window-{DAY10}-{}.state",DAY10+DAY)]);
    }
    #[test] fn day_window_resumes_a_crash_between_archive_and_write() {
        let t=Temp::new();
        let old_end=DAY10+30*DAY;
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(100),100,old_end,1).unwrap();
        let archive=t.0.join(format!("cpu-window-100-{old_end}.state"));
        fs::hard_link(t.0.join("device.state"),&archive).unwrap();
        let old=fs::read(&archive).unwrap();
        // The archive is the committed old snapshot; only exact bytes resume.
        assert_eq!(s.open_day_allocation(DAY10+1,DAY10+DAY,100,&[]).unwrap(),DayOutcome::Open);
        assert_eq!(fs::read(&archive).unwrap(),old);
        assert_eq!(s.0.window.starts_at_ms,DAY10);
        // Cut in the middle of the copy: half of it lies beside, the old day is whole, and the copy is made anew.
        let half=Temp::new();
        let mut s=CpuTimeDevice::create(&half.0,"node".into(),profiled(100),100,old_end,1).unwrap();
        let old=fs::read(half.0.join("device.state")).unwrap();
        let beside=half.0.join(format!("cpu-window-100-{old_end}.state.next"));
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(&beside).unwrap().write_all(&old[..old.len()/2]).unwrap();
        assert_eq!(s.open_day_allocation(DAY10+1,DAY10+DAY,100,&[]).unwrap(),DayOutcome::Open);
        assert_eq!(archives(&half.0),vec![format!("cpu-window-100-{old_end}.state")]);
        assert_eq!(fs::read(half.0.join(format!("cpu-window-100-{old_end}.state"))).unwrap(),old);
        // Different archived bytes are never overwritten or trusted.
        let t2=Temp::new();
        let mut s=CpuTimeDevice::create(&t2.0,"node".into(),profiled(100),100,old_end,1).unwrap();
        let wrong=t2.0.join(format!("cpu-window-100-{old_end}.state"));
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(&wrong).unwrap().write_all(b"different").unwrap();
        assert!(matches!(s.open_day_allocation(DAY10+1,DAY10+DAY,100,&[]),Err(StoreError::Corrupt)));
        assert_eq!(fs::read(&wrong).unwrap(),b"different");
    }
    #[test] fn day_window_keeps_every_slot_and_admission_grows_one() {
        let t=Temp::new();
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(100),DAY10,DAY10+DAY,5).unwrap();
        assert_eq!(s.open_day_allocation(DAY10+DAY,DAY10+2*DAY,100,&[]).unwrap(),DayOutcome::Open);
        assert_eq!(s.0.window.max_leases,5);
        assert_eq!(s.new_lease_slots(DAY10+DAY).unwrap(),5);
    }
    // What the Linux package up to 1.0.0-rc2 left behind: 24 hours for one job, spent by it.
    #[test] fn a_computer_after_its_only_job_works_again_the_next_day(){
        for days in [1u64,3]{
            let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
            a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
            let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
            let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(20),100,100+DAY,1).unwrap();
            let c=one_returned_unit(&mut s,&a,&o,&g,sample,"k");
            assert_eq!((s.remaining_cpu_us(),s.new_lease_slots(200).unwrap()),(0,0));
            // Still the same day: used up, and it says when.
            assert_eq!(s.open_day_allocation(200,DAY*400,2000,&[c.clone()]).unwrap(),DayOutcome::UsedUp{retry_at_ms:DAY});
            let now=days*DAY+7;
            assert_eq!(s.open_day_allocation(now,DAY*400,2000,&[]).unwrap(),DayOutcome::Waiting,"no receipt, no new day");
            assert_eq!(s.open_day_allocation(now,DAY*400,2000,&[c.clone()]).unwrap(),DayOutcome::Open);
            assert_eq!((s.remaining_cpu_us(),s.new_lease_slots(now).unwrap(),s.expires_at_ms()),(2000,1,(days+1)*DAY));
            // The old job is still known: it can never be done twice.
            assert_eq!(s.candidate("l").unwrap(),Some((c.clone(),7)));
            drop(s);let mut s=CpuTimeDevice::open(&t.0).unwrap();
            assert_eq!(s.open_day_allocation(now-DAY,DAY*400,2000,&[c]).unwrap(),DayOutcome::Refused,"a clock that went back");
        }
    }
    #[test] fn a_first_day_without_a_job_is_followed_by_a_whole_one(){
        let t=Temp::new();
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(2000),DAY10+5,DAY10+DAY,1).unwrap();
        assert_eq!(s.open_day_allocation(DAY10+6,DAY*400,2000,&[]).unwrap(),DayOutcome::Open);
        assert_eq!(s.open_day_allocation(DAY10+DAY+1,DAY*400,2000,&[]).unwrap(),DayOutcome::Open);
        assert_eq!((s.remaining_cpu_us(),s.new_lease_slots(DAY10+DAY+1).unwrap()),(2000,1));
    }
    // One day of the Linux package: every sample shows the day's allowance, a job reserves its part, and the last one that
    // does not fit is refused. With samples of one job each the second job of a day would be refused: that is the ledger's rule.
    #[test] fn a_day_holds_as_many_jobs_as_its_allowance(){
        for (sample_shows,jobs) in [(200u64,10usize),(20,1)]{
            let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
            a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(200,0);r.ai=None;
            r.compute.as_mut().unwrap().availability=Availability::Available(sample_shows);
            let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
            let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(200),100,1000,1).unwrap();
            assert_eq!(s.open_day_allocation(101,DAY*400,200,&[]).unwrap(),DayOutcome::Open);
            let mut done=0;
            for n in 0..20{
                if s.remaining_cpu_us()<20{break;}
                s.ensure_cpu_lease_slot(20,102).unwrap();
                let key=format!("k{n}");a.scope.lease=format!("l{n}");g.scope=a.scope.clone();
                if s.hold_claim(ClaimHold{key:key.clone(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation},
                    profiled(20),profiled(200),sample,sample,102).is_err(){break;}
                s.begin_held_claim(&key,a.clone(),&o,&g,profiled(20),profiled(200),sample,sample,102).unwrap();
                s.finish_after_reap(&a,[n+1;32],7,102).unwrap();
                done+=1;
            }
            assert_eq!(done,jobs,"samples of {sample_shows}");
            if jobs==10{assert_eq!(s.open_day_allocation(103,DAY*400,200,&[]).unwrap(),DayOutcome::UsedUp{retry_at_ms:DAY});}
        }
    }
    // Every place where the light can go out between the claim and the receipt. The computer works again, and nothing runs twice.
    #[test] fn a_cut_holds_the_computer_only_until_the_lease_is_over(){
        const MIN:u64=60_000;
        // As the host does it: the results of the present window, each with the Hub's word.
        let owed=|s:&CpuTimeDevice|{let mut v=s.recovery_candidates().unwrap();v.retain(|c|c.attempt.scope.expires_at_ms>s.starts_at_ms());v};
        for place in ["held","begun","finished"]{
            let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
            a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(200,0);r.ai=None;
            r.compute.as_mut().unwrap().availability=Availability::Available(200);
            let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
            let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(200),1,DAY,1).unwrap();
            s.hold_claim(ClaimHold{key:"k".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:a.reservation},profiled(20),profiled(200),sample,sample,101).unwrap();
            if place!="held"{s.begin_held_claim("k",a.clone(),&o,&g,profiled(20),profiled(200),sample,sample,102).unwrap();}
            if place=="finished"{s.finish_after_reap(&a,[1;32],7,103).unwrap();}
            drop(s); // the light goes out
            let mut given:Vec<String>=vec![];
            let mut s=CpuTimeDevice::open(&t.0).unwrap();let over=a.scope.expires_at_ms+2*MIN;
            match place{
                "held"=>{
                    assert_eq!(s.settle_lost(5*MIN,||panic!("no unit began"),|_|panic!("nothing is given up yet")).unwrap(),Some(101+32*MIN));
                    assert!(s.pending_claim().is_some());
                    assert_eq!(s.settle_lost(101+32*MIN,||panic!("no unit began"),|m|given.push(m.into())).unwrap(),None);
                    assert_eq!(s.remaining_cpu_us(),200,"nothing ran, nothing is spent");
                }
                "begun"=>{
                    assert_eq!(s.settle_lost(over-1,||true,|_|panic!("not yet")).unwrap(),Some(over));
                    assert!(s.settle_lost(over,||false,|_|panic!("it lives")).unwrap()>Some(over),"a worker still lives");
                    assert!(s.has_unresolved());
                    assert_eq!(s.settle_lost(over,||true,|m|given.push(m.into())).unwrap(),None);
                    assert_eq!(s.remaining_cpu_us(),180,"what it reserved stays spent");
                    assert_eq!(s.candidate("l").unwrap(),None);
                }
                _=>{
                    assert_eq!(s.settle_lost(over,||true,|m|given.push(m.into())).unwrap(),None);
                    // Never written down for sending: the next day opens without it, once its lease is over.
                    assert_eq!({let v=owed(&s);s.open_day_allocation(DAY+1,DAY*9,200,&v)}.unwrap(),DayOutcome::Open);
                    assert_eq!(s.remaining_cpu_us(),200);
                }
            }
            assert!(s.pending_claim().is_none()&&!s.has_unresolved());
            assert_eq!(given,if place=="finished"{vec![]}else{vec!["m".to_string()]},"named once");
            assert!(matches!(s.settle_lost(1,||true,|_|()),Err(StoreError::Device(DeviceDeny::ClockRegression))));
            let now=2*DAY+5;
            assert_eq!({let v=owed(&s);s.open_day_allocation(now,DAY*9,200,&v)}.unwrap(),DayOutcome::Open);
            s.ensure_cpu_lease_slot(20,now).unwrap();
            // The old unit can not begin again: its lease is known.
            if place!="held"{assert!(s.begin_held_claim("k",a.clone(),&o,&g,profiled(20),profiled(200),sample,sample,now).is_err());}
        }
    }
    // Off for 49 hours: the Hub has forgotten the receipt, this computer has not. Twice in a row.
    #[test] fn a_receipt_seen_once_counts_after_the_hub_forgot_it(){
        let hash=|b:&[u8]|{let mut h=[0u8;32];for (i,v) in b.iter().enumerate(){h[i%32]=h[i%32].wrapping_mul(31).wrapping_add(*v);}h};
        let hex=|b:&[u8]|b.iter().map(|v|format!("{v:02x}")).collect::<String>();
        let t=Temp::new();let(mut a,mut o,mut g,mut r)=fixture();
        a.reservation=b(20,0);o.required=a.reservation;g.required=a.reservation;g.owner_limit=b(100,0);r.ai=None;
        let sample=ProfiledResources{profile:CPU_TIME_US_V1,resources:r};
        let mut s=CpuTimeDevice::create(&t.0,"node".into(),profiled(100),1,DAY,1).unwrap();
        let c=one_returned_unit(&mut s,&a,&o,&g,sample,"k");
        assert!(!s.has_receipt(&c,hash).unwrap(),"sent, no answer seen");
        let path=s.recovery_path(&c).unwrap().unwrap();let raw=fs::read(&path).unwrap();
        let mut file=path.as_os_str().to_os_string();file.push(".receipt");let file=PathBuf::from(file);
        // As execution-journal.mjs writes it.
        let good=format!("{{\"version\":1,\"candidate_sha256\":\"{}\",\"receipt\":{{\"status\":\"SUBMITTED_FOR_REVIEW\",\"issue_id\":\"m\",\"agent_id\":\"a\",\"lease_id\":\"l\",\"artifact_sha256\":\"{}\",\"criteria_revision\":1,\"verified_node\":{{\"node_id\":\"node\"}}}}}}\n",hex(&hash(&raw)),hex(&[1;32]));
        let put=|text:&str|{let _=fs::remove_file(&file);OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file).unwrap().write_all(text.as_bytes()).unwrap();};
        for bad in [good.replace("SUBMITTED_FOR_REVIEW","UNKNOWN"),good.replace("\"l\"","\"other\""),good.replace(&hex(&[1;32]),&hex(&[2;32])),good.replace("revision\":1","revision\":12"),good.replace(&hex(&hash(&raw)),&hex(&[3;32])),String::new()]{
            put(&bad);assert!(!s.has_receipt(&c,hash).unwrap(),"{bad}");
        }
        put(&good);assert!(s.has_receipt(&c,hash).unwrap());
        for hours in [49u64,98]{
            let now=hours*3_600_000;
            let mut seen=s.recovery_candidates().unwrap();seen.retain(|c|c.attempt.scope.expires_at_ms>s.starts_at_ms());
            assert!(seen.iter().all(|c|s.has_receipt(c,hash).unwrap()));
            assert_eq!(s.open_day_allocation(now,DAY*9,100,&seen).unwrap(),DayOutcome::Open,"{hours}");
            assert_eq!(s.remaining_cpu_us(),100);
        }
    }
}
