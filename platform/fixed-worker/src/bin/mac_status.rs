// Windows package builds must not import the Unix-only device store.
#[cfg(unix)]
mod unix_status {
//! Local terminal status of the original CPU ledger. No new ledger, grant,
//! claim, worker spawn, credential handling or network. Opening takes the
//! existing exclusive lock and performs the core's abandoned-next cleanup.
use aegis_node_core::device::store::CpuTimeDevice;
use std::path::Path;

#[derive(Debug,PartialEq,Eq)]
enum Gate { RecoverWorker, RecoverClaim, RecoverCandidate, ClosedWindow, NoCapacity, InspectOnly }
fn gate(pending:bool,unresolved:usize,candidates:usize,start:u64,end:u64,now:u64,
        remaining:u64,slots:Option<usize>)->Gate {
    if unresolved>0{return Gate::RecoverWorker;}
    if pending{return Gate::RecoverClaim;}
    if candidates>0{return Gate::RecoverCandidate;}
    if now<start||now>=end||slots.is_none(){return Gate::ClosedWindow;}
    if remaining==0||slots==Some(0){return Gate::NoCapacity;}
    Gate::InspectOnly
}
fn status(dir:&Path,node:&str,now:u64)->Result<String,&'static str>{
    if !dir.is_absolute()||now==0||now>9_007_199_254_740_991{return Err("invalid_input");}
    // Never infer a new allocation from an open failure.
    let device=CpuTimeDevice::open(dir).map_err(|_|"existing_ledger_unavailable")?;
    if device.node_id()!=node{return Err("node_binding_mismatch");}
    let pending=device.pending_claim().is_some();
    let unresolved=device.unresolved().len();
    let slots=device.new_lease_slots(now).ok();
    let candidates=if unresolved==0{device.recovery_candidates().map_err(|_|"candidate_state_unavailable")?.len()}else{0};
    let state=gate(pending,unresolved,candidates,device.starts_at_ms(),device.expires_at_ms(),
        now,device.remaining_cpu_us(),slots);
    // No node IDs, claim keys, lease IDs, private paths or credential data.
    Ok(format!("state={:?} remaining_cpu_us={} window_start_ms={} window_end_ms={} unresolved_workers={} pending_claim={} durable_candidates={} execution_enabled=false",
        state,device.remaining_cpu_us(),device.starts_at_ms(),device.expires_at_ms(),unresolved,pending,candidates))
}
pub fn main(){
    let mut args=std::env::args_os().skip(1);
    let Some(cmd)=args.next()else{eprintln!("usage: aegis-node-mac-status status <existing-store-dir> <expected-node-id>");std::process::exit(2);};
    let (Some(dir),Some(node))=(args.next(),args.next())else{std::process::exit(2);};
    if cmd!="status"||args.next().is_some(){std::process::exit(2);}
    let Some(node)=node.to_str()else{std::process::exit(2);};
    let Some(now)=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .ok().and_then(|d|u64::try_from(d.as_millis()).ok())else{std::process::exit(2);};
    match status(Path::new(&dir),node,now){
        Ok(s)=>println!("{}",s),
        Err(e)=>{eprintln!("status_unavailable: {}",e);std::process::exit(1);}
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn recovery_precedes_capacity(){
        assert_eq!(gate(true,1,0,10,20,30,0,None),Gate::RecoverWorker);
        assert_eq!(gate(true,0,0,10,20,15,100,Some(1)),Gate::RecoverClaim);
    }
    #[test]fn candidate_precedes_capacity(){
        assert_eq!(gate(false,0,1,10,20,15,100,Some(1)),Gate::RecoverCandidate);
    }
    #[test]fn closed_or_empty_never_ready(){
        assert_eq!(gate(false,0,0,10,20,20,100,Some(1)),Gate::ClosedWindow);
        assert_eq!(gate(false,0,0,10,20,9,100,Some(1)),Gate::ClosedWindow);
        assert_eq!(gate(false,0,0,10,20,15,100,None),Gate::ClosedWindow);
        assert_eq!(gate(false,0,0,10,20,15,0,Some(1)),Gate::NoCapacity);
        assert_eq!(gate(false,0,0,10,20,15,100,Some(0)),Gate::NoCapacity);
        assert_eq!(gate(false,0,0,10,20,15,100,Some(1)),Gate::InspectOnly);
    }
    #[test]fn missing_never_creates(){
        let root=std::env::temp_dir().join(format!("aegis-mac-status-test-{}",std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let dir=root.join("absent");
        assert!(status(&dir,"nod_0000000000000000",1).is_err());
        assert!(!dir.exists());
        std::fs::remove_dir(&root).unwrap();
    }
}

}
#[cfg(unix)]
fn main(){unix_status::main();}
#[cfg(not(unix))]
fn main(){
    eprintln!("mac-status is not available on this platform");
    std::process::exit(2);
}
