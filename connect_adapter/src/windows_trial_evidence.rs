//! Offline, exact-byte evidence validator. An aggregate is not authority.
//! The caller must supply actual local file hashes and a fresh authenticated
//! approval; this module has no network, claim, execution or installation.
use serde::Deserialize;
use std::collections::{BTreeMap,BTreeSet};
use aegis_node_core::admission::JSON_SAFE_MAX;
const MAX:u64=JSON_SAFE_MAX;
const FILES:[&str;8]=["README.md","aggregate-qualification.ps1","aegis-node-windows-host.exe","qualify_cpu.exe","aegis-node-cpu-worker.exe","qualify_cpu.rs","qualify-owner-trial.ps1","setup-owner-trial.ps1"];
fn hash(s:&str)->bool{s.len()==64&&s.bytes().all(crate::node_enrollment::lower_hex)&&s.bytes().any(|b|b!=b'0')}
fn positive(v:u64)->bool{v>0&&v<=MAX}
fn without_bom(raw:&[u8])->&[u8]{raw.strip_prefix(&[0xef,0xbb,0xbf]).unwrap_or(raw)}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest{
    source_head:String,target:String,test_only:bool,signed:bool,
    execution_enabled:bool,qualification_approved:bool,sha256:BTreeMap<String,String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurement{
    sha256:String,measured_at_ms:u64,trials:u32,
    observe_stop_with_period_us_max:u64,burst_accounting_us_max:u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Aggregate{
    schema:String,qualification_approved:bool,requires_same_host_and_tool_attestation:bool,
    tool_source_sha256:String,tool_binary_sha256:String,host_id:String,
    measurement_count:usize,multiplier:u32,processors:u32,rate_basis_points:u32,
    observe_stop_us:u64,burst_accounting_us:u64,stop_margin_us:u64,
    minimum_reservation_us:u64,measurements:Vec<Measurement>,
}
/// Immutable result of validation. The hash strings are computed over the
/// original bytes (including BOM/line endings), not reserialized JSON.
pub(crate) struct TrialEvidence{
    manifest_sha256:String,aggregate_sha256:String,
    pub(crate) processors:u32,pub(crate) rate_basis_points:u32,
    pub(crate) observe_stop_us:u64,pub(crate) burst_accounting_us:u64,
    pub(crate) oldest_ms:u64,pub(crate) newest_ms:u64,
    pub(crate) minimum_reservation_us:u64,
    pub(crate) worker_sha256:String,
}
impl TrialEvidence{
    pub(crate) fn hashes(&self)->(&str,&str){(&self.manifest_sha256,&self.aggregate_sha256)}
    pub(crate) fn matches_approval(&self,approval:&crate::node_enrollment::WindowsActivationEvidence)->bool{
        approval.matches_local(&self.manifest_sha256,&self.aggregate_sha256)&&
            approval.approved_at()>=self.newest_ms
    }
}
/// actual_files must be independently hashed from the running package;
/// actual_host is the same local pseudonymous derivation as qualify_cpu.
/// Report hash set is from the raw retained JSON files, not the aggregate.
pub(crate) fn validate_trial_evidence(
    manifest_raw:&[u8],aggregate_raw:&[u8],actual_files:&BTreeMap<String,String>,
    actual_host:&str,actual_reports:&BTreeSet<String>,now:u64,
    digest:impl Fn(&[u8])->String,
)->Option<TrialEvidence>{
    if manifest_raw.is_empty()||manifest_raw.len()>16384||aggregate_raw.is_empty()||
        aggregate_raw.len()>65536||!positive(now)||!hash(actual_host){return None;}
    let m:Manifest=serde_json::from_slice(without_bom(manifest_raw)).ok()?;
    let a:Aggregate=serde_json::from_slice(without_bom(aggregate_raw)).ok()?;
    if m.source_head.len()!=40||!m.source_head.bytes().all(crate::node_enrollment::lower_hex)||
        m.target!="x86_64-pc-windows-msvc"||!m.test_only||m.signed||
        m.execution_enabled||m.qualification_approved||
        m.sha256.len()!=FILES.len()||!FILES.iter().all(|name|m.sha256.get(*name).is_some_and(|h|hash(h)))||
        &m.sha256!=actual_files||a.schema!="aegis.windows.cpu-qualification.aggregate.v2"||
        a.qualification_approved||!a.requires_same_host_and_tool_attestation||
        a.host_id!=actual_host||a.tool_source_sha256!=m.sha256["qualify_cpu.rs"]||
        a.tool_binary_sha256!=m.sha256["qualify_cpu.exe"]||a.multiplier!=2||
        !(1..=64).contains(&a.processors)||!(1..=10_000).contains(&a.rate_basis_points)||
        !(5..=64).contains(&a.measurement_count)||a.measurement_count!=a.measurements.len()||
        actual_reports.len()!=a.measurement_count{return None;}
    let mut hashes=BTreeSet::new();let mut times=BTreeSet::new();let mut obs=0;let mut burst=0;
    for row in &a.measurements{
        if !hash(&row.sha256)||!hashes.insert(row.sha256.clone())||
            !positive(row.measured_at_ms)||row.measured_at_ms>now||!times.insert(row.measured_at_ms)||
            !(1..=100_000).contains(&row.trials)||!positive(row.observe_stop_with_period_us_max)||
            row.burst_accounting_us_max>MAX{return None;}
        obs=obs.max(row.observe_stop_with_period_us_max);burst=burst.max(row.burst_accounting_us_max);
    }
    if &hashes!=actual_reports{return None;}
    let obs=obs.checked_mul(2)?;let burst=burst.checked_mul(2)?;
    let margin=obs.checked_mul(u64::from(a.processors))?.checked_add(burst)?.max(1_000_000);
    let minimum=margin.checked_add(1_000_000)?;
    if !positive(obs)||!positive(burst)||!positive(minimum)||
        a.observe_stop_us!=obs||a.burst_accounting_us!=burst||
        a.stop_margin_us!=margin||a.minimum_reservation_us!=minimum{return None;}
    let manifest_sha256=digest(manifest_raw);let aggregate_sha256=digest(aggregate_raw);
    if !hash(&manifest_sha256)||!hash(&aggregate_sha256){return None;}
    Some(TrialEvidence{manifest_sha256,aggregate_sha256,processors:a.processors,
        rate_basis_points:a.rate_basis_points,observe_stop_us:obs,burst_accounting_us:burst,
        oldest_ms:*times.first()?,newest_ms:*times.last()?,minimum_reservation_us:minimum,
        worker_sha256:m.sha256["aegis-node-cpu-worker.exe"].clone()})
}
// Owner-local evidence, never a mission-provided path. Reuse the existing
// Windows SHA-256 provider and qualifier host-id domain. This is correlation,
// not attestation against a malicious same-user administrator.
#[cfg(windows)]
pub(crate) fn load_running_trial(evidence_dir:&std::path::Path,now:u64)->Option<TrialEvidence>{
    use std::{fs,io::Read,os::windows::fs::MetadataExt,path::Path};
    use aegis_node_core::device::windows_key::DeviceKeyVault;
    fn digest(bytes:&[u8])->String{DeviceKeyVault::sha256(bytes).iter().map(|b|format!("{b:02x}")).collect()}
    fn regular(path:&Path,max:u64)->Option<Vec<u8>>{
        let meta=fs::symlink_metadata(path).ok()?;
        if !meta.is_file()||meta.file_attributes()&0x400!=0||meta.len()==0||meta.len()>max{return None;}
        let mut bytes=Vec::new();
        fs::File::open(path).ok()?.take(max+1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64==meta.len()).then_some(bytes)
    }
    fn directory(path:&Path)->bool{
        path.is_absolute()&&fs::symlink_metadata(path).ok().is_some_and(|m|m.is_dir()&&m.file_attributes()&0x400==0)
    }
    let exe=std::env::current_exe().ok()?;
    if exe.file_name()?.to_str()? != "aegis-node-windows-host.exe"{return None;}
    let root=exe.parent()?;
    if !directory(root)||!directory(evidence_dir)||evidence_dir.starts_with(root){return None;}
    let manifest=regular(&root.join("BUILD-MANIFEST.json"),16384)?;
    let mut files=BTreeMap::new();
    for name in FILES{
        files.insert(name.to_owned(),digest(&regular(&root.join(name),64*1024*1024)?));
    }
    let aggregate=regular(&evidence_dir.join("qualification-aggregate.json"),65536)?;
    let mut reports=BTreeSet::new();
    // The integrated owner workflow creates exactly five independent runs.
    for i in 1..=5{
        let raw=regular(&evidence_dir.join(format!("report-{i}.json")),65536)?;
        if !reports.insert(digest(&raw)){return None;}
        let log=evidence_dir.join(format!("report-{i}.stderr.log"));
        let meta=fs::symlink_metadata(log).ok()?;
        if !meta.is_file()||meta.file_attributes()&0x400!=0||meta.len()>65536{return None;}
    }
    validate_trial_evidence(&manifest,&aggregate,&files,&local_host_id()?,&reports,now,digest)
}
#[cfg(windows)]
fn local_host_id()->Option<String>{
    use std::ffi::c_void;
    use aegis_node_core::device::windows_key::DeviceKeyVault;
    #[link(name="advapi32")]
    extern "system"{fn RegGetValueW(key:*mut c_void,subkey:*const u16,value:*const u16,flags:u32,
        kind:*mut u32,data:*mut c_void,len:*mut u32)->i32;}
    let sub:Vec<u16>="SOFTWARE\\Microsoft\\Cryptography".encode_utf16().chain(Some(0)).collect();
    let name:Vec<u16>="MachineGuid".encode_utf16().chain(Some(0)).collect();
    let mut buf=[0u16;80];let mut bytes=(buf.len()*2) as u32;let mut kind=0u32;
    let hklm=0x80000002u32 as i32 as isize as *mut c_void;
    if unsafe{RegGetValueW(hklm,sub.as_ptr(),name.as_ptr(),0x00010002,&mut kind,buf.as_mut_ptr().cast(),&mut bytes)}!=0||
        kind!=1||bytes<2||bytes%2!=0||bytes as usize>buf.len()*2{return None;}
    let n=bytes as usize/2;
    if buf[n-1]!=0{return None;}
    let guid=String::from_utf16(&buf[..n-1]).ok()?.to_ascii_lowercase();
    if guid.len()!=36||!guid.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()})||
        guid=="00000000-0000-0000-0000-000000000000"{return None;}
    Some(DeviceKeyVault::sha256(format!("aegis.windows.cpu-qualification.host.v1:{guid}").as_bytes())
        .iter().map(|b|format!("{b:02x}")).collect())
}
#[cfg(test)]
mod tests{
    use super::*;use serde_json::{json,Value};
    fn fixture()->(Value,Value,BTreeMap<String,String>,BTreeSet<String>,String){
        let files=FILES.iter().enumerate().map(|(i,n)|(n.to_string(),format!("{:064x}",i+1))).collect::<BTreeMap<_,_>>();
        let reports=(1..=5).map(|i|format!("{:064x}",100+i)).collect::<BTreeSet<_>>();
        let host="f".repeat(64);
        let rows=reports.iter().enumerate().map(|(i,h)|json!({"sha256":h,"measured_at_ms":100+i,
            "trials":300,"observe_stop_with_period_us_max":100_000,"burst_accounting_us_max":100_000})).collect::<Vec<_>>();
        let m=json!({"source_head":"a".repeat(40),"target":"x86_64-pc-windows-msvc","test_only":true,
            "signed":false,"execution_enabled":false,"qualification_approved":false,"sha256":files});
        let a=json!({"schema":"aegis.windows.cpu-qualification.aggregate.v2","qualification_approved":false,
            "requires_same_host_and_tool_attestation":true,"tool_source_sha256":files["qualify_cpu.rs"],
            "tool_binary_sha256":files["qualify_cpu.exe"],"host_id":host,"measurement_count":5,
            "multiplier":2,"processors":4,"rate_basis_points":5000,"observe_stop_us":200000,
            "burst_accounting_us":200000,"stop_margin_us":1000000,"minimum_reservation_us":2000000,"measurements":rows});
        (m,a,files,reports,host)
    }
    #[test]
    fn exact_evidence_and_worst_of_five_are_required(){
        let(m,a,f,r,h)=fixture();
        let check=|m:&Value,a:&Value,f:&BTreeMap<String,String>,r:&BTreeSet<String>,h:&str|
            validate_trial_evidence(m.to_string().as_bytes(),a.to_string().as_bytes(),f,h,r,200,|_|"c".repeat(64));
        let e=check(&m,&a,&f,&r,&h).unwrap();
        assert_eq!(e.minimum_reservation_us,2_000_000);assert_eq!(e.oldest_ms,100);assert_eq!(e.newest_ms,104);
        for (key,value) in [("qualification_approved",json!(true)),("measurement_count",json!(4)),("multiplier",json!(1)),
            ("minimum_reservation_us",json!(1)),("observe_stop_us",json!(1)),("processors",json!(65)),("tool_binary_sha256",json!("x"))]{
            let mut bad=a.clone();bad[key]=value;assert!(check(&m,&bad,&f,&r,&h).is_none(),"{key}");
        }
        let mut bad=a.clone();bad["measurements"][1]["measured_at_ms"]=json!(100);
        assert!(check(&m,&bad,&f,&r,&h).is_none());
        let mut bad=m.clone();bad["execution_enabled"]=json!(true);assert!(check(&bad,&a,&f,&r,&h).is_none());
        let mut f2=f.clone();f2.insert("qualify_cpu.exe".into(),"9".repeat(64));assert!(check(&m,&a,&f2,&r,&h).is_none());
        let mut r2=r.clone();r2.pop_first();assert!(check(&m,&a,&f,&r2,&h).is_none());
        assert!(check(&m,&a,&f,&r,&"e".repeat(64)).is_none());
    }
}
