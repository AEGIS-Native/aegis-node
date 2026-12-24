//! Windows snapshot file I/O for the existing device snapshot codec.
//! NOT an active DurableDevice implementation or an allocation authority.
//! Trusted installer must provide a private, local NTFS directory, with its
//! ACL and ancestor namespace exclusively controlled by the owner runtime.
//! Handle ACL and local-volume validation are implemented below. Installer
//! provisioning, power-loss durability and remote reconciliation remain gates;
//! no production caller or launch path may use this primitive until proven.
use super::{DeviceWindow,BTreeMap};
use super::snapshot::{self,Result,StoreError,MAX_BYTES};
use super::windows_acl::{verify_package_acl,verify_private_acl};
use std::{ffi::c_void,fs::{self,File,OpenOptions},io::{Read,Write},
    os::windows::{ffi::OsStrExt,fs::OpenOptionsExt,io::AsRawHandle},
    path::{Component,Path,PathBuf,Prefix}};

const REPARSE:u32=0x400;
const DIRECTORY:u32=0x10;
const OPEN_REPARSE:u32=0x00200000;
const BACKUP_SEMANTICS:u32=0x02000000;
const WRITE_THROUGH:u32=0x80000000;
const MOVE_REPLACE:u32=1;
const MOVE_WRITE_THROUGH:u32=8;

#[repr(C)]
#[derive(Default)]
struct FileTime { low:u32,high:u32 }
#[repr(C)]
#[derive(Default)]
struct FileInfo {
    attributes:u32, creation:FileTime, access:FileTime, write:FileTime,
    volume:u32, size_high:u32, size_low:u32, links:u32, index_high:u32,index_low:u32,
}
#[link(name="kernel32")]
extern "system" {
    fn GetFileInformationByHandle(handle:*mut c_void,info:*mut FileInfo)->i32;
    fn GetFileType(handle:*mut c_void)->u32;
    fn MoveFileExW(existing:*const u16,new:*const u16,flags:u32)->i32;
    fn GetDriveTypeW(root:*const u16)->u32;
    fn GetVolumeInformationByHandleW(handle:*mut c_void,name:*mut u16,name_len:u32,serial:*mut u32,
        component_len:*mut u32,flags:*mut u32,fs_name:*mut u16,fs_len:u32)->i32;
}
fn inspect(f:&File,dir:bool,volume:Option<u32>)->Result<FileInfo>{
    let mut info=FileInfo::default();
    if unsafe{GetFileType(f.as_raw_handle())}!=1 ||
        unsafe{GetFileInformationByHandle(f.as_raw_handle(),&mut info)}==0 {
        return Err(StoreError::UntrustedDirectory);
    }
    if info.attributes&REPARSE!=0 || (info.attributes&DIRECTORY!=0)!=dir ||
        (!dir&&info.links!=1) || volume.is_some_and(|v|v!=info.volume) {
        return Err(StoreError::UntrustedDirectory);
    }
    Ok(info)
}
fn wide(p:&Path)->Result<Vec<u16>>{
    let mut w=p.as_os_str().encode_wide().collect::<Vec<_>>();
    if w.contains(&0){return Err(StoreError::UntrustedDirectory);}
    w.push(0);Ok(w)
}
pub(super) fn absent(p:&Path)->Result<bool>{
    match fs::symlink_metadata(p){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),
        Err(e)=>Err(e.into()),
        Ok(_)=>Ok(false),
    }
}
pub(super) fn file(p:&Path,new:bool,write:bool,volume:u32)->Result<File>{
    let flags=OPEN_REPARSE|if write{WRITE_THROUGH}else{0};
    let f=if new{super::windows_acl::create_private_file(p,write,flags)?}
        else{OpenOptions::new().read(true).write(write).share_mode(0).custom_flags(flags).open(p)?};
    inspect(&f,false,Some(volume))?;
    verify_private_acl(&f,false)?;
    Ok(f)
}
// Loader-compatible read sharing only; refuse concurrent writes/deletes.
pub(super) fn pin_read_only_file(p:&Path,volume:u32)->Result<File>{pinned(p,volume,|f|verify_private_acl(f,false))}
/// The same for a program that Windows Installer laid.
pub(super) fn pin_installed_file(p:&Path,volume:u32)->Result<File>{pinned(p,volume,verify_package_acl)}
fn pinned(p:&Path,volume:u32,verify:fn(&File)->Result<()>)->Result<File>{
    let f=OpenOptions::new().read(true).share_mode(1).custom_flags(OPEN_REPARSE).open(p)?;
    inspect(&f,false,Some(volume))?;
    verify(&f)?;
    Ok(f)
}
// Same-directory no-replace publication for a fresh private record.
// Not evidence of power-loss namespace durability.
pub(super) fn publish_new(from:&Path,to:&Path)->Result<()>{
    if from.parent()!=to.parent()||from==to{return Err(StoreError::UntrustedDirectory);}
    let from=wide(from)?;let to=wide(to)?;
    if unsafe{MoveFileExW(from.as_ptr(),to.as_ptr(),MOVE_WRITE_THROUGH)}==0{
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
/// What a cut left beside its place: written, never moved there, so never
/// published. Only under the lock of its owner and only when the caller has
/// checked that nothing depends on it. A name that is not a plain private file
/// of ours is left alone and refused.
fn clear_unpublished(next:&Path,volume:u32)->Result<()>{
    if absent(next)?{return Ok(());}
    drop(file(next,false,true,volume)?);
    fs::remove_file(next)?;
    if !absent(next)?{return Err(StoreError::RecoveryRequired);}
    Ok(())
}
fn read_bytes(f:&mut File)->Result<Vec<u8>>{
    let mut bytes=Vec::new();
    f.take((MAX_BYTES+1) as u64).read_to_end(&mut bytes)?;
    if bytes.len()>MAX_BYTES{return Err(StoreError::Corrupt);}
    Ok(bytes)
}

// Handles pin the inspected local drive directory chain against replacement
// by ordinary file operations. The private installer ACL is still mandatory;
// this is NOT a sandbox for adversarial same-user processes.
pub(super) fn directory_chain(path:&Path)->Result<(Vec<File>,u32)>{
    directory_chain_inner(path,verify_private_root)
}
fn verify_private_root(f:&File)->Result<()>{verify_private_acl(f,true)}
/// The folder of the installed programs (windows_acl::verify_package_acl).
pub(super) fn package_chain(path:&Path)->Result<(Vec<File>,u32)>{directory_chain_inner(path,verify_package_acl)}
fn directory_chain_inner(path:&Path,verify:fn(&File)->Result<()>)->Result<(Vec<File>,u32)>{
    if !path.is_absolute(){return Err(StoreError::UntrustedDirectory);}
    let mut components=path.components();
    if !matches!(components.next(),Some(Component::Prefix(p))
        if matches!(p.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_))) ||
        !matches!(components.next(),Some(Component::RootDir)) ||
        !components.all(|c|matches!(c,Component::Normal(_))) {
        return Err(StoreError::UntrustedDirectory);
    }
    let mut ancestors=path.ancestors().filter(|p|p.has_root()).collect::<Vec<_>>();
    ancestors.reverse();
    let root=ancestors.first().ok_or(StoreError::UntrustedDirectory)?;
    if ancestors.len()<2||unsafe{GetDriveTypeW(wide(root)?.as_ptr())}!=3{return Err(StoreError::UntrustedDirectory);}
    let mut handles=Vec::new();
    let mut volume=None;
    for p in ancestors{
        let f=OpenOptions::new().read(true).share_mode(3)
            .custom_flags(BACKUP_SEMANTICS|OPEN_REPARSE).open(p)?;
        let info=inspect(&f,true,volume)?;
        volume=Some(info.volume);handles.push(f);
    }
    let dir=handles.last().ok_or(StoreError::UntrustedDirectory)?;
    verify(dir)?;
    let mut fs_name=[0u16;32];let mut flags=0;
    if unsafe{GetVolumeInformationByHandleW(dir.as_raw_handle(),std::ptr::null_mut(),0,
        std::ptr::null_mut(),std::ptr::null_mut(),&mut flags,fs_name.as_mut_ptr(),fs_name.len() as u32)}==0||
        flags&8==0||fs_name[..5]!=[78,84,70,83,0]{return Err(StoreError::UntrustedDirectory);}
    Ok((handles,volume.ok_or(StoreError::UntrustedDirectory)?))
}

// Compare physical directory identities, not case-sensitive path strings.
 // Hold each verified chain for the complete host session. The final ID of
 // each root must not occur in another root's ancestor chain (aliases,
 // case variations and alternate short names cannot hide overlap).
pub(super) fn distinct_private_roots(paths:&[&Path])->Result<Vec<Vec<File>>>{
    if paths.len()!=4{return Err(StoreError::UntrustedDirectory);}
    distinct_chains(paths,true)
}
// `package`: the last path is the folder of the installed programs.
fn distinct_chains(paths:&[&Path],package:bool)->Result<Vec<Vec<File>>>{
    let mut chains=Vec::new();let mut ids=Vec::new();
    for (n,path) in paths.iter().enumerate(){
        let (chain,_)=if package&&n+1==paths.len(){package_chain(path)?}else{directory_chain(path)?};
        let mut current=Vec::new();
        for f in &chain{
            let i=inspect(f,true,None)?;
            if i.index_high==0&&i.index_low==0{return Err(StoreError::UntrustedDirectory);}
            current.push((i.volume,i.index_high,i.index_low));
        }
        ids.push(current);chains.push(chain);
    }
    for (n,id) in ids.iter().enumerate(){
        let final_id=id.last().ok_or(StoreError::UntrustedDirectory)?;
        if ids.iter().enumerate().any(|(other,chain)|other!=n&&chain.contains(final_id)){
            return Err(StoreError::UntrustedDirectory);
        }
    }
    Ok(chains)
}

/// Keep the private qualification directory and its record and raw reports
/// pinned for the whole turn. Same NTFS/ACL/reparse/hardlink rules as the
/// existing worker and ledger; no arbitrary remote file reader.
pub struct PinnedQualification{
    _directories:Vec<Vec<File>>,_files:Vec<File>,
    pub record:Vec<u8>,pub reports:Vec<Vec<u8>>,
}
// `count` reads the number of raw reports named by the record; the record
// itself is judged later by the caller, which re-derives it from these bytes.
pub(super) fn pin_qualification(qualification:&Path,count:impl Fn(&[u8])->Option<usize>)->Result<PinnedQualification>{
    let chains=distinct_chains(&[qualification],false)?;
    let volume=inspect(chains[0].last().ok_or(StoreError::UntrustedDirectory)?,true,None)?.volume;
    let mut pins=Vec::new();
    let mut read=|path:&Path,max:u64|->Result<Vec<u8>>{
        let mut f=pin_read_only_file(path,volume)?;
        let len=f.metadata()?.len();
        if len>max||len==0{return Err(StoreError::Corrupt);}
        let mut bytes=Vec::new();
        (&mut f).take(max+1).read_to_end(&mut bytes)?;
        if bytes.len() as u64!=len{return Err(StoreError::Corrupt);}
        pins.push(f);Ok(bytes)
    };
    let record=read(&qualification.join("record.json"),16384)?;
    let n=count(&record).filter(|n|(5..=64).contains(n)).ok_or(StoreError::Corrupt)?;
    let mut reports=Vec::new();
    for i in 1..=n{
        reports.push(read(&qualification.join(format!("report-{i}.json")),65536)?);
    }
    drop(read);
    Ok(PinnedQualification{_directories:chains,_files:pins,record,reports})
}
/// Exclusive lifetime lock via a non-sharing handle to the permanent marker.
/// No fallback to device.next and no reset. A cut may leave files that were
/// written and never published; they are cleared here, under the lock, when the
/// published ledger is whole (the Unix store does the same). Whoever publishes
/// does so before it acts, so the older state still says what is open and the
/// rule of the lease ends it.
/// Caller must retain this guard until reconciliation is complete.
pub(super) struct SnapshotFiles {
    dir:PathBuf,_directories:Vec<File>,_lock:File,volume:u32,
    published:bool,loaded:bool,poisoned:bool,
}
impl SnapshotFiles {
    pub(super) fn acquire_private_installer_directory(dir:&Path,fresh:bool)->Result<Self>{
        let (directories,volume)=directory_chain(dir)?;
        let marker=dir.join("device.lock");
        let state=dir.join("device.state");
        let next=dir.join("device.next");
        if fresh && (!absent(&marker)?||!absent(&state)?||!absent(&next)?){
            return Err(StoreError::Exists);
        }
        let lock=match file(&marker,fresh,true,volume){
            Err(StoreError::Io(e)) if !fresh&&e.kind()==std::io::ErrorKind::NotFound=>return Err(StoreError::Missing),
            Err(StoreError::Io(e)) if e.raw_os_error()==Some(32)=>return Err(StoreError::Locked),
            other=>other?,
        };
        if fresh{
            // Never remove this marker on failure or restart.
            lock.sync_all()?;
            if !absent(&state)?||!absent(&next)?{return Err(StoreError::Exists);}
        } else {
            if absent(&state)?{return Err(StoreError::Missing);}
            let mut left=Vec::new();
            if !absent(&next)?{left.push(next.clone());}
            for entry in fs::read_dir(dir)?{
                let name=entry?.file_name();let Some(name)=name.to_str() else{continue;};
                if name.ends_with(".next")&&(name.starts_with("return-")||name.starts_with("cpu-window-")){left.push(dir.join(name));}
            }
            if !left.is_empty(){
                snapshot::decode(&read_bytes(&mut file(&state,false,false,volume)?)?)?;
                for p in left{clear_unpublished(&p,volume)?;}
            }
        }
        Ok(Self{dir:dir.to_owned(),_directories:directories,_lock:lock,volume,
            published:!fresh,loaded:false,poisoned:false})
    }
    // No-clobber journal publication under the original exclusive lock.
    // A partial staging record is fenced, never overwritten or deleted.
    // Idempotent readback is allowed only for identical canonical bytes.
    pub(super) fn publish_return_record(&self,name:&str,bytes:&[u8])->Result<()>{
        if self.poisoned||!self.published||name.is_empty()||name.len()>256||
            !name.starts_with("return-")||!name.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'))||
            bytes.is_empty()||bytes.len()>262144{return Err(StoreError::ReturnDenied);}
        let path=self.dir.join(name);
        let next=self.dir.join(format!("{name}.next"));
        if !absent(&next)?{return Err(StoreError::RecoveryRequired);}
        let exact=|p:&Path|->Result<()>{
            let mut f=pin_read_only_file(p,self.volume)?;
            let mut raw=Vec::new();(&mut f).take(262145).read_to_end(&mut raw)?;
            if raw!=bytes{return Err(StoreError::ReturnDenied);}Ok(())
        };
        if !absent(&path)?{return exact(&path);}
        let mut f=file(&next,true,true,self.volume)?;
        f.write_all(bytes)?;f.sync_all()?;drop(f);
        publish_new(&next,&path)?;
        exact(&path)
    }
    // First-submission storage primitive. Still not an authorization or
    // dispatch. No production caller until independent Windows gates.
    pub(super) fn stage_return(&self,c:&crate::Candidate,bytes:&[u8])->Result<()>{
        let name=super::return_journal::return_name(c)?;
        if !self.loaded||!absent(&self.dir.join(format!("{name}.intent")))?||
            !absent(&self.dir.join(format!("{name}.receipt")))?{
            return Err(StoreError::RecoveryRequired);
        }
        self.publish_return_record(&name,bytes)
    }
    // Reserve the one original send before a future network mutation.
    // Source fixture only; no caller can dispatch review.submit yet.
    pub(super) fn reserve_fixed_send(&self,c:&crate::Candidate,raw:&[u8],retry_key:&str)->Result<()>{
        let name=super::return_journal::return_name(c)?;
        if !self.loaded||!absent(&self.dir.join(format!("{name}.receipt")))?||
            !absent(&self.dir.join(format!("{name}.intent")))?{
            return Err(StoreError::RecoveryRequired);
        }
        let mut spool=pin_read_only_file(&self.dir.join(&name),self.volume)?;
        let mut existing=Vec::new();(&mut spool).take(262145).read_to_end(&mut existing)?;
        if existing!=raw{return Err(StoreError::ReturnDenied);}
        let marker=super::return_journal::encode_send_intent(raw,retry_key)?;
        self.publish_return_record(&format!("{name}.intent"),marker.as_bytes())
    }
    // Exact canonical spool/intent under the original lock. Never create,
    // repair, read a caller path, or follow a reparse/hardlink.
    pub(super) fn with_return_spool<T>(&self,c:&crate::Candidate,
        read:impl FnOnce(&[u8],&[u8])->T)->Result<Option<T>>{
        if self.poisoned||!self.published{return Err(StoreError::ReturnDenied);}
        let name=super::return_journal::return_name(c)?;
        let spool=self.dir.join(&name);let intent=self.dir.join(format!("{name}.intent"));
        let receipt=self.dir.join(format!("{name}.receipt"));
        // A partially published record is uncertainty, never UNKNOWN.
        for suffix in [".next",".intent.next",".receipt.next"]{
            if !absent(&self.dir.join(format!("{name}{suffix}")))?{return Err(StoreError::RecoveryRequired);}
        }
        if absent(&intent)?{
            if !absent(&receipt)?{return Err(StoreError::RecoveryRequired);}
            return Ok(None);
        }
        if absent(&spool)?{return Err(StoreError::RecoveryRequired);}
        let mut s=pin_read_only_file(&spool,self.volume)?;
        let mut i=pin_read_only_file(&intent,self.volume)?;
        let mut raw=Vec::new();let mut marker=Vec::new();
        (&mut s).take(262145).read_to_end(&mut raw)?;
        (&mut i).take(4097).read_to_end(&mut marker)?;
        if raw.is_empty()||raw.len()>262144||marker.is_empty()||marker.len()>4096{
            return Err(StoreError::ReturnDenied);
        }
        // Keep both pinned handles until the authenticated read returns.
        Ok(Some(read(&raw,&marker)))
    }
    // Read only the exact canonical receipt written after authenticated
    // reconciliation. Existing spool and intent stay pinned during the check.
    // This is a private durable completion marker, not a new grant.
    pub(super) fn has_verified_return(&self,c:&crate::Candidate)->Result<bool>{
        self.has_verified_return_for_key(c,None)
    }
    pub(super) fn has_verified_return_for_key(&self,c:&crate::Candidate,expected_key:Option<&str>)->Result<bool>{
        let name=super::return_journal::return_name(c)?;
        let path=self.dir.join(format!("{name}.receipt"));
        let checked=self.with_return_spool(c,|raw,intent|->Result<bool>{
            if absent(&path)?{return Ok(false);}
            // Reuse canonical send encoding: the original key stands at its
            // exact place. No loose JSON or arbitrary marker trust.
            let text=std::str::from_utf8(intent).map_err(|_|StoreError::ReturnDenied)?;
            let key=text.strip_suffix("\"}\n").and_then(|s|s.rsplit_once("\"retry_key\":\"").map(|(_,k)|k))
                .ok_or(StoreError::ReturnDenied)?;
            if expected_key.is_some_and(|expected|expected!=key){return Ok(false);}
            let marker=super::return_journal::encode_send_intent(raw,key)?;
            if marker.as_bytes()!=intent||!super::return_journal::names_retry_key(raw,key){
                return Err(StoreError::ReturnDenied);
            }
            let expected=super::return_journal::encode_verified_receipt(c,super::ed25519_seed::sha256(raw))?;
            let mut f=pin_read_only_file(&path,self.volume)?;
            let mut bytes=Vec::new();(&mut f).take(4097).read_to_end(&mut bytes)?;
            if bytes!=expected.as_bytes(){return Err(StoreError::ReturnDenied);}
            Ok(true)
        })?;
        checked.unwrap_or(Ok(false))
    }
    /// The Hub has no receipt for this result and its lease is over (the shared
    /// rule `day::owed`): closed here as lost, never counted as done.
    pub(super) fn record_lost(&self,c:&crate::Candidate)->Result<()>{
        self.publish_return_record(&format!("{}.lost",super::return_journal::return_name(c)?),Self::lost_text(c).as_bytes())
    }
    fn lost_text(c:&crate::Candidate)->String{
        let hex:String=c.artifact_sha256.iter().map(|b|format!("{b:02x}")).collect();
        format!("{{\"version\":1,\"answer\":\"lost\",\"artifact_sha256\":\"{hex}\"}}\n")
    }
    pub(super) fn is_lost(&self,c:&crate::Candidate)->Result<bool>{
        self.has_exact(&format!("{}.lost",super::return_journal::return_name(c)?),Self::lost_text(c).as_bytes())
    }
    /// Done with its receipt, or closed as lost: it holds the computer no longer.
    pub(super) fn is_closed(&self,c:&crate::Candidate)->Result<bool>{
        Ok(self.is_lost(c)?||self.has_verified_return(c)?)
    }
    /// A claim whose outcome nobody will ever know, by its own key.
    pub(super) fn record_given_up(&self,key:&str)->Result<()>{
        self.publish_return_record(&format!("return-given-up-{key}"),b"given up\n")
    }
    pub(super) fn is_given_up(&self,key:&str)->Result<bool>{
        self.has_exact(&format!("return-given-up-{key}"),b"given up\n")
    }
    fn has_exact(&self,name:&str,want:&[u8])->Result<bool>{
        let path=self.dir.join(name);
        if absent(&path)?{return Ok(false);}
        let mut f=pin_read_only_file(&path,self.volume)?;
        let mut raw=Vec::new();(&mut f).take(4097).read_to_end(&mut raw)?;
        if raw!=want{return Err(StoreError::ReturnDenied);}
        Ok(true)
    }
    /// Open a ledger with a cut unit or claim in it, only to settle that.
    pub(super) fn load_to_settle(&mut self)->Result<(DeviceWindow,BTreeMap<String,u64>)>{
        let result=self.inspect_recovery(true);
        if result.is_ok(){self.loaded=true;}else{self.poisoned=true;}
        result
    }
    // Preserve the committed previous window before publishing a new one.
    // NTFS private-file checks forbid hardlinks; use the existing create-new,
    // sync, no-replace publication and exact readback pattern instead.
    pub(super) fn archive_window(&self,w:&DeviceWindow,usage:&BTreeMap<String,u64>)->Result<()>{
        if self.poisoned||!self.published||!self.loaded{return Err(StoreError::RecoveryRequired);}
        let bytes=snapshot::encode(w,true,usage)?;
        let mut state=file(&self.dir.join("device.state"),false,false,self.volume)?;
        if read_bytes(&mut state)?!=bytes{return Err(StoreError::Corrupt);}
        drop(state);
        let archive=self.dir.join(format!("cpu-window-{}-{}.state",w.starts_at_ms,w.expires_at_ms));
        let next=archive.with_extension("state.next");
        if !absent(&next)?{return Err(StoreError::RecoveryRequired);}
        if absent(&archive)?{
            let mut f=file(&next,true,true,self.volume)?;
            f.write_all(&bytes)?;f.sync_all()?;drop(f);
            publish_new(&next,&archive)?;
        }
        let mut f=file(&archive,false,true,self.volume)?;
        f.sync_all()?;
        if read_bytes(&mut f)?!=bytes{return Err(StoreError::Corrupt);}
        Ok(())
    }
    // Read-only recovery view while holding the original exclusive lock.
    // Never sets loaded, never authorizes persist or clears an ambiguity.
    pub(super) fn inspect_recovery(&self,expected_cpu:bool)->Result<(DeviceWindow,BTreeMap<String,u64>)>{
        if self.poisoned{return Err(StoreError::Poisoned);}
        if !self.published{return Err(StoreError::Missing);}
        if !absent(&self.dir.join("device.next"))?{return Err(StoreError::RecoveryRequired);}
        let mut f=file(&self.dir.join("device.state"),false,false,self.volume)?;
        let (window,cpu,usage)=snapshot::decode(&read_bytes(&mut f)?)?;
        if cpu!=expected_cpu{return Err(StoreError::Corrupt);}
        Ok((window,usage))
    }
    pub(super) fn load(&mut self,expected_cpu:bool)->Result<(DeviceWindow,BTreeMap<String,u64>)>{
        let result=self.inspect_recovery(expected_cpu).and_then(|(window,usage)|{
            if snapshot::requires_reconciliation(&window){return Err(StoreError::RecoveryRequired);}
            Ok((window,usage))
        });
        if result.is_ok(){self.loaded=true;}else{self.poisoned=true;}
        result
    }
    // Lower-level I/O only: the future shared DurableDevice transition owns
    // admission, candidate validity, recovery and monotonic budgets.
    // A successful write/readback is NOT proof of namespace durability after
    // sudden power loss. Keep production launch disabled until that gate.
    pub(super) fn persist(&mut self,window:&DeviceWindow,cpu:bool,usage:&BTreeMap<String,u64>)->Result<()>{
        if self.poisoned{return Err(StoreError::Poisoned);}
        let result=(||{
            if self.published&&!self.loaded{return Err(StoreError::RecoveryRequired);}
            if !self.published&&(!window.leases.is_empty()||window.claim_hold.is_some()||
                window.last_now_ms!=window.starts_at_ms){return Err(StoreError::Corrupt);}
            let bytes=snapshot::encode(window,cpu,usage)?;
            let state=self.dir.join("device.state");
            let next=self.dir.join("device.next");
            if !absent(&next)?{return Err(StoreError::RecoveryRequired);}
            if self.published{
                // Inspect destination under the same private lock before replace.
                let _existing=file(&state,false,false,self.volume)?;
            }else if !absent(&state)?{return Err(StoreError::Exists);}
            let mut f=file(&next,true,true,self.volume)?;
            f.write_all(&bytes)?;f.sync_all()?;drop(f);
            // Same directory and volume, NO cross-volume copy fallback.
            let flags=MOVE_WRITE_THROUGH|if self.published{MOVE_REPLACE}else{0};
            let from=wide(&next)?;let to=wide(&state)?;
            if unsafe{MoveFileExW(from.as_ptr(),to.as_ptr(),flags)}==0{
                return Err(std::io::Error::last_os_error().into());
            }
            let mut f=file(&state,false,true,self.volume)?;
            f.sync_all()?;
            if read_bytes(&mut f)?!=bytes{return Err(StoreError::Corrupt);}
            Ok(())
        })();
        if result.is_err(){self.poisoned=true;}else{self.published=true;self.loaded=true;}
        result
    }
}
/// Separate lifetime event lock in the original private ledger directory.
/// This lock is never the CPU ledger lock, so a serial turn can use the
/// existing engine. A permanent marker and staged write fence ambiguity.
/// A cursor is not a lease, proof of settlement or work grant.
pub struct EventCursor{
    dir:PathBuf,_directories:Vec<File>,_lock:File,volume:u32,
    tag:[u8;32],after:u64,pending:u64,poisoned:bool,
}
impl EventCursor{
    const MAGIC:&'static [u8;8]=b"AEGEVT01";
    fn encode(tag:[u8;32],after:u64,pending:u64)->Vec<u8>{
        let mut b=Self::MAGIC.to_vec();
        b.extend_from_slice(&tag);b.extend_from_slice(&after.to_le_bytes());
        b.extend_from_slice(&pending.to_le_bytes());
        b.extend_from_slice(&super::ed25519_seed::sha256(&b));
        b
    }
    fn decode(b:&[u8],tag:[u8;32])->Result<(u64,u64)>{
        if b.len()!=88||b.get(..8)!=Some(Self::MAGIC.as_slice())||
            b[8..40]!=tag||b[56..]!=super::ed25519_seed::sha256(&b[..56]){
            return Err(StoreError::Corrupt);
        }
        let after=u64::from_le_bytes(b[40..48].try_into().map_err(|_|StoreError::Corrupt)?);
        let pending=u64::from_le_bytes(b[48..56].try_into().map_err(|_|StoreError::Corrupt)?);
        if after>crate::admission::JSON_SAFE_MAX||pending>crate::admission::JSON_SAFE_MAX||
            (pending!=0&&after.checked_add(1)!=Some(pending)){return Err(StoreError::Corrupt);}
        Ok((after,pending))
    }
    pub(super) fn acquire(dir:&Path,tag:[u8;32],fresh:bool)->Result<Self>{
        if tag==[0;32]{return Err(StoreError::Corrupt);}
        let (directories,volume)=directory_chain(dir)?;
        let state=dir.join("event.state");let next=dir.join("event.next");
        if fresh&&(!absent(&state)?||!absent(&next)?){return Err(StoreError::Exists);}
        let lock=file(&dir.join("event.lock"),fresh,true,volume)?;
        let mut cursor=Self{dir:dir.to_owned(),_directories:directories,_lock:lock,volume,tag,after:0,pending:0,poisoned:false};
        if fresh{
            cursor._lock.sync_all()?;
            cursor.write(0,0,false)?;
        }else{
            if absent(&state)?{return Err(StoreError::RecoveryRequired);}
            let mut f=file(&state,false,false,volume)?;
            let (after,pending)=Self::decode(&read_bytes(&mut f)?,tag)?;drop(f);
            clear_unpublished(&next,volume)?;
            cursor.after=after;cursor.pending=pending;
        }
        Ok(cursor)
    }
    fn write(&mut self,after:u64,pending:u64,replace:bool)->Result<()>{
        if self.poisoned{return Err(StoreError::Poisoned);}
        let result=(||{
            let state=self.dir.join("event.state");let next=self.dir.join("event.next");
            if !absent(&next)?{return Err(StoreError::RecoveryRequired);}
            if replace{
                let mut old=file(&state,false,false,self.volume)?;
                if Self::decode(&read_bytes(&mut old)?,self.tag)?!=(self.after,self.pending){
                    return Err(StoreError::RecoveryRequired);
                }
            }else if !absent(&state)?{return Err(StoreError::Exists);}
            let bytes=Self::encode(self.tag,after,pending);
            let mut f=file(&next,true,true,self.volume)?;
            f.write_all(&bytes)?;f.sync_all()?;drop(f);
            let flags=MOVE_WRITE_THROUGH|if replace{MOVE_REPLACE}else{0};
            if unsafe{MoveFileExW(wide(&next)?.as_ptr(),wide(&state)?.as_ptr(),flags)}==0{
                return Err(std::io::Error::last_os_error().into());
            }
            let mut f=file(&state,false,true,self.volume)?;
            f.sync_all()?;
            if read_bytes(&mut f)?!=bytes{return Err(StoreError::Corrupt);}
            Ok(())
        })();
        if result.is_err(){self.poisoned=true;}else{self.after=after;self.pending=pending;}
        result
    }
    pub fn confirmed(&self)->Option<u64>{(!self.poisoned&&self.pending==0).then_some(self.after)}
    pub fn pending(&self)->Option<u64>{(self.pending!=0).then_some(self.pending)}
    /// Persist uncertainty BEFORE entering the existing claim/return engine.
    /// A restart with a pending event must reconcile, never retry it.
    pub fn begin(&mut self,seq:u64)->bool{
        if self.confirmed().and_then(|v|v.checked_add(1))!=Some(seq)||seq>crate::admission::JSON_SAFE_MAX{return false;}
        self.write(self.after,seq,true).is_ok()
    }
    /// Step over events that are no work for this device (messages, reviews,
    /// missions it cannot run, history the Hub no longer keeps). Never while
    /// an event is pending: an unknown outcome is not stepped over.
    pub fn skip(&mut self,old:u64,to:u64)->bool{
        if self.confirmed()!=Some(old)||to<=old||to>crate::admission::JSON_SAFE_MAX{return false;}
        self.write(to,0,true).is_ok()
    }
    /// The pending event was begun but the ledger proves nothing ran for it:
    /// it is read again. The cursor does not move.
    pub fn abandon(&mut self)->bool{
        if self.poisoned||self.pending==0{return false;}
        self.write(self.after,0,true).is_ok()
    }
    /// Trusted adapter only, after the original durable verified return or
    /// explicit non-work handling. No pending sequence can be skipped.
    pub fn confirm(&mut self,old:u64,seq:u64)->bool{
        if self.poisoned||self.after!=old||self.pending!=seq||seq==0||old.checked_add(1)!=Some(seq){return false;}
        self.write(seq,0,true).is_ok()
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::Budget;
    use std::sync::atomic::{AtomicU64,Ordering};
    static SEQ:AtomicU64=AtomicU64::new(0);
    // Synthetic test data only, never owner credentials or a real allocation.
    struct Temp(PathBuf);
    impl Temp{fn new()->Self{
        let p=std::env::temp_dir().join(format!("aegis-node-win-snapshot-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        super::super::windows_acl::create_test_directory(&p,false);Self(p)
    }}
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    #[test]
    fn new_private_file_keeps_exact_owner_and_never_replaces_existing(){
        let t=Temp::new();
        let (_dirs,volume)=directory_chain(&t.0).unwrap();
        let p=t.0.join("explicit-owner");
        let mut f=file(&p,true,true,volume).unwrap();
        f.write_all(b"original").unwrap();f.sync_all().unwrap();drop(f);
        assert!(file(&p,true,true,volume).is_err());
        let mut f=file(&p,false,false,volume).unwrap();
        assert_eq!(read_bytes(&mut f).unwrap(),b"original");
    }
    #[test]
    fn event_cursor_durable_pending_and_exact_confirmation(){
        let temp=Temp::new();let tag=[7;32];
        let mut c=EventCursor::acquire(&temp.0,tag,true).unwrap();
        assert_eq!(c.confirmed(),Some(0));assert!(!c.begin(2));
        assert!(c.begin(1));assert_eq!(c.confirmed(),None);
        assert!(EventCursor::acquire(&temp.0,tag,false).is_err());
        drop(c);
        let mut c=EventCursor::acquire(&temp.0,tag,false).unwrap();
        assert_eq!(c.pending(),Some(1));assert!(!c.begin(1));
        assert!(!c.confirm(0,2));assert!(c.confirm(0,1));
        drop(c);
        assert!(EventCursor::acquire(&temp.0,[8;32],false).is_err());
        assert!(EventCursor::acquire(&temp.0,tag,true).is_err());
        let c=EventCursor::acquire(&temp.0,tag,false).unwrap();
        assert_eq!(c.confirmed(),Some(1));drop(c);
        let mut c=EventCursor::acquire(&temp.0,tag,false).unwrap();
        assert!(!c.skip(0,5)&&!c.skip(1,1)&&!c.skip(1,0));assert!(c.skip(1,5));
        assert!(!c.abandon());assert!(c.begin(6));assert!(c.abandon());assert_eq!(c.confirmed(),Some(5));
        assert!(c.begin(6));assert!(!c.skip(5,7)&&!c.skip(6,7));assert!(c.confirm(5,6));
        drop(c);
        fs::write(temp.0.join("event.next"),b"interrupted").unwrap();
        // A cut before the move: the published cursor counts, the other is cleared.
        let mut c=EventCursor::acquire(&temp.0,tag,false).unwrap();
        assert_eq!(c.confirmed(),Some(6));assert!(!temp.0.join("event.next").exists());
        assert!(c.begin(7));drop(c);
        // Without a whole cursor nothing is cleared and nothing is guessed.
        fs::write(temp.0.join("event.next"),b"interrupted").unwrap();
        fs::write(temp.0.join("event.state"),b"torn").unwrap();
        assert!(EventCursor::acquire(&temp.0,tag,false).is_err());
        assert!(temp.0.join("event.next").exists());
    }
    fn window()->DeviceWindow{
        DeviceWindow::new("node".into(),Budget{compute_units:100,ai_tokens:0},100,1000,10).unwrap()
    }
    #[test]fn exclusive_marker_and_shared_codec_reopen(){
        let t=Temp::new();
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,true).unwrap();
        s.persist(&window(),true,&BTreeMap::new()).unwrap();
        assert!(matches!(SnapshotFiles::acquire_private_installer_directory(&t.0,false),Err(StoreError::Locked)));
        let bytes=fs::read(t.0.join("device.state")).unwrap();
        assert_eq!(bytes,snapshot::encode(&window(),true,&BTreeMap::new()).unwrap());
        drop(s);
        let mut reopened=SnapshotFiles::acquire_private_installer_directory(&t.0,false).unwrap();
        let (w,usage)=reopened.load(true).unwrap();
        reopened.persist(&w,true,&usage).unwrap();
        drop(reopened);
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),bytes);
        assert!(matches!(SnapshotFiles::acquire_private_installer_directory(&t.0,true),Err(StoreError::Exists)));
    }
    #[test]fn interrupted_publish_and_lost_state_never_reset(){
        let t=Temp::new();
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,true).unwrap();
        s.persist(&window(),true,&BTreeMap::new()).unwrap();drop(s);
        fs::write(t.0.join("device.next"),b"unfinished").unwrap();
        // A torn ledger: the file beside it is not touched, nothing starts.
        let whole=fs::read(t.0.join("device.state")).unwrap();
        fs::write(t.0.join("device.state"),b"torn").unwrap();
        assert!(SnapshotFiles::acquire_private_installer_directory(&t.0,false).is_err());
        assert!(t.0.join("device.next").exists());
        fs::write(t.0.join("device.state"),&whole).unwrap();
        // A whole one: what was never published goes, all three kinds; the rest stays.
        for n in ["return-a.next","return-a.receipt.next","cpu-window-1-2.state.next"]{fs::write(t.0.join(n),b"cut").unwrap();}
        for n in ["return-a","event.next"]{fs::write(t.0.join(n),b"kept").unwrap();}
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,false).unwrap();
        for n in ["device.next","return-a.next","return-a.receipt.next","cpu-window-1-2.state.next"]{assert!(!t.0.join(n).exists(),"{n}");}
        for n in ["return-a","event.next"]{assert!(t.0.join(n).exists(),"{n}");}
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),whole);
        let (w,usage)=s.load(true).unwrap();s.persist(&w,true,&usage).unwrap();
        s.publish_return_record("return-b",b"one").unwrap();drop(s);
        // The same record again after a cut before its move.
        fs::write(t.0.join("return-c.next"),b"on").unwrap();
        let s=SnapshotFiles::acquire_private_installer_directory(&t.0,false).unwrap();
        s.publish_return_record("return-c",b"one").unwrap();drop(s);
        fs::write(t.0.join("device.next"),b"unfinished").unwrap();
        fs::remove_file(t.0.join("device.state")).unwrap();
        assert!(matches!(SnapshotFiles::acquire_private_installer_directory(&t.0,false),Err(StoreError::Missing)));
        assert!(matches!(SnapshotFiles::acquire_private_installer_directory(&t.0,true),Err(StoreError::Exists)));
    }
    #[test]fn broad_acl_denied_before_marker_creation(){
        let p=std::env::temp_dir().join(format!("aegis-node-win-broad-{}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        super::super::windows_acl::create_test_directory(&p,true);
        let t=Temp(p);
        assert!(matches!(SnapshotFiles::acquire_private_installer_directory(&t.0,true),Err(StoreError::UntrustedDirectory)));
        assert!(!t.0.join("device.lock").exists());
    }
    #[test]fn persisted_claim_hold_requires_reconciliation_not_reset(){
        use super::super::ClaimHold;
        use crate::admission::{Availability,Observation,Resources};
        let t=Temp::new();
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,true).unwrap();
        let mut w=window();
        s.persist(&w,true,&BTreeMap::new()).unwrap();
        let hold=ClaimHold{key:"task-1".into(),mission:"mission".into(),agent:"agent".into(),policy_revision:1,
            required:Budget{compute_units:20,ai_tokens:0}};
        w.hold_claim(hold,Resources{compute:Some(Observation{availability:Availability::Available(100),observed_at_ms:100,expires_at_ms:999}),ai:None},101).unwrap();
        s.persist(&w,true,&BTreeMap::new()).unwrap();drop(s);
        let bytes=fs::read(t.0.join("device.state")).unwrap();
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,false).unwrap();
        assert!(matches!(s.load(true),Err(StoreError::RecoveryRequired)));
        assert!(matches!(s.persist(&window(),true,&BTreeMap::new()),Err(StoreError::Poisoned)));
        drop(s);
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),bytes);
    }
    #[test]fn corrupt_or_wrong_profile_poisoned_without_replace(){
        let t=Temp::new();
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,true).unwrap();
        s.persist(&window(),true,&BTreeMap::new()).unwrap();drop(s);
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,false).unwrap();
        assert!(matches!(s.load(false),Err(StoreError::Corrupt)));
        assert!(matches!(s.persist(&window(),true,&BTreeMap::new()),Err(StoreError::Poisoned)));
        drop(s);
        fs::write(t.0.join("device.state"),b"corrupt").unwrap();
        let mut s=SnapshotFiles::acquire_private_installer_directory(&t.0,false).unwrap();
        assert!(matches!(s.load(true),Err(StoreError::Corrupt)));
        assert!(matches!(s.persist(&window(),true,&BTreeMap::new()),Err(StoreError::Poisoned)));
        assert_eq!(fs::read(t.0.join("device.state")).unwrap(),b"corrupt");
    }
}
