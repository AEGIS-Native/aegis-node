//! CI-only initial allocation helper. Not a product binary or a recovery
//! path. Reuses the exact CpuTimeDevice create/open and protected directory
//! boundaries. The existing native installer still validates the full
//! policy and authenticates both identities before publication.
#[cfg(target_os="macos")]
mod beta {
    use std::{fs,io::Read,path::Path};
    use aegis_node_core::{Budget,admission::{ProfiledBudget,CPU_TIME_US_V1},device::store::CpuTimeDevice};
    use aegis_node_connect_adapter::macos_session::protected_directory;
    use sha2::{Digest,Sha256};
    const ORIGIN:&str="https://ai-agent-world-staging.tradefabric-ops.workers.dev";
    fn digest(raw:&[u8])->String{Sha256::digest(raw).iter().map(|b|format!("{b:02x}")).collect()}
    fn scope(raw:&[u8],expected:&str,now:u64)->Option<(String,u64,u64,u64)>{
        if raw.is_empty()||raw.len()>16384||digest(raw)!=expected{return None}
        let p:serde_json::Value=serde_json::from_slice(raw).ok()?;
        let c=p.get("consent")?;let s=p.get("scope")?;
        let node=c.get("node_id")?.as_str()?;
        let start=s.get("day_start_ms")?.as_u64()?;let end=s.get("day_end_ms")?.as_u64()?;
        let daily=c.get("daily_cpu_us")?.as_u64()?;let approval=c.get("checked_at_ms")?.as_u64()?;
        let expiry=c.get("expires_at_ms")?.as_u64()?;
        if p.get("version")?.as_u64()!=Some(1)||!p.get("key_service")?.as_str()?.starts_with("aegis.beta.")||
            c.get("origin")?.as_str()!=Some(ORIGIN)||c.get("profile")?.as_str()!=Some(CPU_TIME_US_V1)||
            c.get("enabled")?.as_bool()!=Some(true)||p.get("execution_allowed")?.as_bool()!=Some(true)||
            p.get("owner_priority_clear")?.as_bool()!=Some(true)||p.get("local_stop_clear")?.as_bool()!=Some(true)||
            !p.get("grants")?.as_array()?.is_empty()||
            node.len()!=20||!node.starts_with("nod_")||!node[4..].bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))||
            c.get("owner_id")?.as_str()!=Some("own_3def5a59b69e6eeb")||c.get("agent_id")?.as_str()!=Some("agt_d1e361fe221f614d")||
            s.get("per_turn_cpu_us")?.as_u64()!=Some(2_000_000)||!(10_000_000..=20_000_000).contains(&daily)||
            start==0||end<=start||end-start>86_400_000||end>9_007_199_254_740_991||
            now<start||now>=end||approval<start||approval>now||expiry<=now||expiry>end{return None}
        Some((node.into(),daily,start,end))
    }
    pub fn run()->Option<()>{
        let dir=std::env::args_os().nth(1)?;if std::env::args_os().count()!=2{return None}
        let dir=Path::new(&dir);
        let root=std::env::var_os("AEGIS_MAC_BETA_ROOT")?;
        let root=Path::new(&root);
        let runner=fs::canonicalize(std::env::var_os("RUNNER_TEMP")?).ok()?;
        if root==runner||!root.starts_with(&runner)||dir.parent()!=Some(root)||dir.file_name()?.to_str()? != "cpu-device-v1"{return None}
        let uid=unsafe{libc::geteuid()};
        // Both directories must already exist and be private; no reset or cleanup.
        protected_directory(root,uid)?;let before=protected_directory(dir,uid)?;
        if fs::read_dir(dir).ok()?.next().is_some(){return None}
        let mut raw=Vec::new();std::io::stdin().take(16385).read_to_end(&mut raw).ok()?;
        let expected=std::env::var("AEGIS_MAC_BETA_POLICY_SHA256").ok()?;
        let now=u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_millis()).ok()?;
        let (node,daily,start,end)=scope(&raw,&expected,now)?;
        if protected_directory(dir,uid)!=Some(before){return None}
        let d=CpuTimeDevice::create(dir,node,ProfiledBudget{profile:CPU_TIME_US_V1,budget:Budget{compute_units:daily,ai_tokens:0}},start,end,8).ok()?;
        if !d.matches_allocated_day(start,end,daily){return None}
        println!("BETA_INITIAL_LEDGER_CREATED");
        Some(())
    }
    #[cfg(test)]
    mod tests{
        use super::*;
        #[test]fn exact_test_fixture_only(){
            let raw=serde_json::to_vec(&serde_json::json!({"version":1,"key_service":"aegis.beta.test","execution_allowed":true,"owner_priority_clear":true,"local_stop_clear":true,"grants":[],"consent":{"node_id":"nod_1111111111111111","origin":ORIGIN,"profile":"cpu_time_us_v1","enabled":true,"owner_id":"own_3def5a59b69e6eeb","agent_id":"agt_d1e361fe221f614d","daily_cpu_us":10000000,"checked_at_ms":100,"expires_at_ms":500},"scope":{"day_start_ms":100,"day_end_ms":500,"per_turn_cpu_us":2000000}})).unwrap();
            let hash=digest(&raw);
            assert!(scope(&raw,&hash,101).is_some());
            assert!(scope(&raw,"wrong",101).is_none());
            assert!(scope(&raw,&hash,500).is_none());
        }
    }
}
fn main(){
    #[cfg(target_os="macos")]
    if beta::run().is_some(){return}
    eprintln!("BETA_INITIAL_LEDGER_DENIED");std::process::exit(1)
}
