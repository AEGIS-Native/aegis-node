//! This computer's own qualification (docs/design/node-pairing-shared-v1.md 4A.2).
//! Windows-only: the platform reads (package hash, host id, OS build, processor
//! count), the pinned load of the stored record and the measuring run. Every
//! decision is in node_qualification, which is tested on Linux.
use crate::node_qualification::{derive,never_began,runs_to_drop,package_is_its_manifest,Blocked,DEFAULT_MAX_AGE_MS,Here,Os,Stored,Verdict};
use aegis_node_core::hub_clock;
use aegis_node_core::device::{windows_key::DeviceKeyVault,windows_runtime::{pin_qualification_artifacts,PinnedQualification}};
use std::{io::Write,path::{Path,PathBuf},process::{Command,Stdio}};

pub(crate) const METHOD:&str="windows-job-object/v2";
const RATE_BP:u32=5_000;
const RUNS:usize=5;
/// A desktop is often busy right after sign-in: 6 of 14 runs did not begin on a fresh one (2026-12-22).
const TRIES:usize=20;
const PAUSE:std::time::Duration=std::time::Duration::from_secs(20);
const MAX_MANIFEST:usize=16_384;

fn digest(bytes:&[u8])->[u8;32]{DeviceKeyVault::sha256(bytes)}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn package()->Option<PathBuf>{std::env::current_exe().ok()?.parent().map(Path::to_path_buf)}

/// sha256 of the exact BUILD-MANIFEST.json bytes in this package, when the
/// files beside it, and the worker in its folder, are the ones it names.
pub(crate) fn own_build()->Option<String>{build_of(&package()?).map(|b|b.0)}
/// (build, worker hash)
fn build_of(package:&Path)->Option<(String,String)>{
    let raw=std::fs::read(package.join("BUILD-MANIFEST.json")).ok()?;
    if raw.is_empty()||raw.len()>MAX_MANIFEST{return None;}
    // The installed app keeps the worker in its own folder; the unpacked package has it beside the host.
    let worker=package_is_its_manifest(&raw,|f|std::fs::read(package.join(f))
        .or_else(|_|std::fs::read(package.join("worker").join(f))).ok().map(|b|hex(&digest(&b))))?;
    Some((hex(&digest(&raw)),worker))
}

#[link(name="kernel32")]
extern "system"{fn GetActiveProcessorCount(group:u16)->u32;fn MoveFileExW(existing:*const u16,new:*const u16,flags:u32)->i32;}
// The same RTL_OSVERSIONINFOW layout the measuring tool uses; RtlGetVersion
// fills only these fields.
#[repr(C)]
struct OsVersion{size:u32,major:u32,minor:u32,build:u32,platform:u32,csd:[u16;128]}
#[link(name="ntdll")]
extern "system"{fn RtlGetVersion(info:*mut OsVersion)->i32;}
#[link(name="advapi32")]
extern "system"{fn RegGetValueW(key:*mut c_void,subkey:*const u16,value:*const u16,flags:u32,
    kind:*mut u32,data:*mut c_void,len:*mut u32)->i32;}
use std::ffi::c_void;

fn os_build()->Option<String>{
    let mut info=OsVersion{size:std::mem::size_of::<OsVersion>() as u32,major:0,minor:0,build:0,platform:0,csd:[0;128]};
    if unsafe{RtlGetVersion(&mut info)}!=0{return None;}
    Some(format!("{}.{}.{}",info.major,info.minor,info.build))
}
// Same pseudonymous host domain as the qualifier: the raw GUID never leaves this process.
fn host_id()->Option<String>{
    let sub:Vec<u16>="SOFTWARE\\Microsoft\\Cryptography".encode_utf16().chain(Some(0)).collect();
    let name:Vec<u16>="MachineGuid".encode_utf16().chain(Some(0)).collect();
    let mut buf=[0u16;80];let mut bytes=(buf.len()*2) as u32;let mut kind=0u32;
    let hklm=0x8000_0002u32 as i32 as isize as *mut c_void;
    if unsafe{RegGetValueW(hklm,sub.as_ptr(),name.as_ptr(),0x0001_0002,&mut kind,buf.as_mut_ptr().cast(),&mut bytes)}!=0||
        kind!=1||bytes<2||bytes%2!=0||bytes as usize>buf.len()*2{return None;}
    let n=bytes as usize/2;
    if buf[n-1]!=0{return None;}
    let guid=String::from_utf16(&buf[..n-1]).ok()?.to_ascii_lowercase();
    if guid.len()!=36||!guid.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()})||
        guid=="00000000-0000-0000-0000-000000000000"{return None;}
    Some(hex(&digest(format!("aegis.windows.cpu-qualification.host.v1:{guid}").as_bytes())))
}
fn here(package:&Path)->Option<(Here,String)>{
    let (build,worker)=build_of(package)?;
    let processors=Some(unsafe{GetActiveProcessorCount(0)}).filter(|p|*p>0)?;
    Some((Here{platform:Os::Windows,build_manifest_sha256:build,method:METHOD.into(),
        host_id:host_id()?,processors,os_build:os_build()?},worker))
}

/// The stored record, with the pinned files kept alive for the whole turn.
pub(crate) struct Loaded{stored:Stored,worker:String,_pins:PinnedQualification}
impl Loaded{
    pub(crate) fn stored(&self)->&Stored{&self.stored}
    /// The installed worker is the one this build names.
    pub(crate) fn names_worker(&self,installed:&[u8;32])->bool{self.worker==hex(installed)}
}
/// Owner-local, private qualification directory only: record.json and its raw reports.
/// It is checked in this computer's own time, in which it was written, and handed over in the Hub's, in which the host lives.
pub(crate) fn load(qualification:&Path)->Option<Loaded>{
    let (here,worker)=here(&package()?)?;
    let pins=pin_qualification_artifacts(qualification,|record|{
        let v:serde_json::Value=serde_json::from_slice(record).ok()?;
        v["report_sha256"].as_array().map(Vec::len)
    })?;
    let stored=Stored::open(&pins.record,&pins.reports,&here,hub_clock::local_now_ms(),digest)?.in_the_time_of(hub_clock::in_hub_time);
    Some(Loaded{stored,worker,_pins:pins})
}

fn write_new(path:&Path,bytes:&[u8])->std::io::Result<()>{
    let mut file=std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
fn remove_owned(path:&Path)->std::io::Result<()>{
    match std::fs::remove_file(path){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        other=>other,
    }
}
fn wide(path:&Path)->Option<Vec<u16>>{
    use std::os::windows::ffi::OsStrExt;
    let mut w:Vec<u16>=path.as_os_str().encode_wide().collect();
    if w.contains(&0){return None;}
    w.push(0);Some(w)
}
/// Atomic replace of one same-directory file (MoveFileExW with replace and
/// write-through). std::fs::rename refuses an existing destination on Windows.
fn replace(from:&Path,to:&Path)->std::io::Result<()>{
    let (Some(from),Some(to))=(wide(from),wide(to))else{return Err(std::io::ErrorKind::InvalidInput.into());};
    if unsafe{MoveFileExW(from.as_ptr(),to.as_ptr(),1|8)}==0{Err(std::io::Error::last_os_error())}else{Ok(())}
}
/// Only the files this measurement owns may be in the installation's
/// qualification directory; anything else is not ours to touch or delete.
fn owned_name(name:&str)->bool{
    let name=name.strip_suffix(".new").unwrap_or(name);
    if name=="record.json"{return true;}
    name.strip_prefix("report-").and_then(|s|s.strip_suffix(".json"))
        .is_some_and(|n|n.len()<=2&&n.bytes().all(|b|b.is_ascii_digit())&&
            n.parse::<u8>().is_ok_and(|i|(1..=64).contains(&i)))
}
fn owned_dir(path:&Path)->bool{
    let Ok(mut entries)=std::fs::read_dir(path)else{return false;};
    entries.all(|entry|entry.is_ok_and(|entry|entry.file_type().is_ok_and(|t|t.is_file())&&
        entry.file_name().to_str().is_some_and(owned_name)))
}

/// One run of the measuring tool: its exit code and its report. One run takes
/// half a minute, so Stop ends the tool at once; the unit it measures lies in
/// the tool's own kill-on-close job and ends with it.
fn run_tool(tool:&Path,manifest:&Path,stop:&mut impl FnMut()->bool)->Option<(Option<i32>,Vec<u8>)>{
    use std::io::Read;
    let mut child=Command::new(tool).arg("--build-manifest").arg(manifest).arg("--rate").arg(RATE_BP.to_string())
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut out=child.stdout.take()?;
    let reader=std::thread::spawn(move||{let mut bytes=Vec::new();
        out.by_ref().take(65_537).read_to_end(&mut bytes).ok().map(|_|bytes)});
    let code=loop{
        match child.try_wait(){
            Ok(Some(status))=>break Some(status.code()),
            Ok(None) if !stop()=>std::thread::sleep(std::time::Duration::from_millis(100)),
            _=>{let _=child.kill();let _=child.wait();break None;}
        }
    };
    let report=reader.join().ok().flatten();
    Some((code?,report?))
}

/// Runs the measuring tool five times, one after another, keeps each raw
/// report and writes the record atomically. Returns the one RESULT code the
/// shell shows. Never a Hub call, never a permission, never a claim.
/// `progress` is told the run that starts now (1..=5); `stop` is asked all the
/// time, and a stopped measurement is not a result.
pub(crate) fn measure(qualification:&Path,mut progress:impl FnMut(u8),
    mut stop:impl FnMut()->bool)->&'static str{
    let Some(package)=package()else{return "measurement_failed"};
    let Some((here,_))=here(&package)else{return "package_not_its_manifest"};
    if !qualification.is_absolute()||!owned_dir(qualification){return "qualification_dir_unverified";}
    let tool=package.join("qualify_cpu.exe");
    let manifest=package.join("BUILD-MANIFEST.json");
    let mut raw:Vec<Vec<u8>>=Vec::new();let mut step=1;
    for attempt in 0..TRIES{
        if raw.len()==RUNS{break;}
        if stop(){return "measurement_failed";}
        eprintln!("PROGRESS run={} of={RUNS} attempt={}",raw.len()+1,attempt+1);
        // A step that is told is never taken back.
        step=step.max(raw.len()+1);progress(step as u8);
        let Some((code,report))=run_tool(&tool,&manifest,&mut stop)else{return "measurement_failed"};
        match code{
            Some(0)=>{},
            // The measuring tool refuses to run inside a Job object.
            Some(3)=>return "measure_inside_job_refused",
            _=>return "measurement_failed",
        }
        if report.is_empty()||report.len()>65_536{return "measurement_failed";}
        if never_began(&report){
            // A desktop right after sign-in is often busy: try again, but a
            // Stop is not made to wait 20 s for the next look.
            for _ in 0..20{
                if stop(){return "measurement_failed";}
                std::thread::sleep(PAUSE/20);
            }
            continue;
        }
        raw.push(report);
        if raw.len()==RUNS{
            let n=runs_to_drop(&raw,&here,hub_clock::local_now_ms(),digest);
            if n>0&&attempt+1<TRIES{eprintln!("stage measured_again {n}");raw.drain(..n);}
        }
    }
    if raw.len()<RUNS{return "computer_too_busy_to_measure";}
    let stamp=hub_clock::local_now_ms();
    let Some(record)=derive(&raw,&here,stamp,DEFAULT_MAX_AGE_MS,digest)else{return "measurement_not_accepted";};
    let Ok(record_raw)=serde_json::to_vec(&record)else{return "measurement_failed";};
    if Stored::open(&record_raw,&raw,&here,stamp,digest).is_none(){return "measurement_not_accepted";}
    // Stage every new file first; then the old record is removed before its
    // reports are replaced, so no moment keeps a record its reports contradict.
    for (i,bytes) in raw.iter().enumerate(){
        let staged=qualification.join(format!("report-{}.json.new",i+1));
        if remove_owned(&staged).is_err()||write_new(&staged,bytes).is_err(){return "measurement_failed";}
    }
    let record_new=qualification.join("record.json.new");
    if remove_owned(&record_new).is_err()||write_new(&record_new,&record_raw).is_err(){return "measurement_failed";}
    if remove_owned(&qualification.join("record.json")).is_err(){return "measurement_failed";}
    for i in 1..=RUNS{
        let name=qualification.join(format!("report-{i}.json"));
        let staged=qualification.join(format!("report-{i}.json.new"));
        if remove_owned(&name).is_err()||std::fs::rename(&staged,&name).is_err(){return "measurement_failed";}
    }
    if replace(&record_new,&qualification.join("record.json")).is_err(){return "measurement_failed";}
    // Read the effect back exactly as the turn will read it: same private-file
    // pins and the same shared rule. A record that does not load is not usable.
    if load(qualification).is_none(){return "qualification_dir_unverified";}
    if record.result==Verdict::PASS{"measured_pass"}else{Blocked::Failed(record.reason).code()}
}
