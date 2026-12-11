//! Existing Hub events.next sequence contract. A hint only authorizes a
//! bounded read, never a claim. No clock polling or independent scheduler.
//! The persistent cursor belongs to the trusted owner runtime; it must
//! advance only after the existing engine has recorded a terminal outcome.
use serde::Deserialize;
use aegis_node_core::admission::JSON_SAFE_MAX;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page{events:Vec<Event>,next_after:u64,head:u64,#[serde(default)]trimmed:Option<serde_json::Value>}
#[derive(Deserialize)]
struct Event{seq:u64,kind:String,issue_id:Option<String>,at:u64}
#[derive(Debug,PartialEq,Eq)]
pub enum WakeResult{
    Idle,AlreadyConfirmed,Confirmed{after:u64,more:bool},ReconcileRequired,
}
#[derive(Debug,PartialEq,Eq)]
pub(crate) enum EventDisposition{
    /// Existing durable journal has established terminal state, or the
    /// authorized owner explicitly handled a non-work event.
    Confirmed,
    /// Includes unavailable, blocked, interrupted, unknown receipt, and
    /// unsupported work. No cursor advance, no automatic retry.
    ReconcileRequired,
}
/// One event per read keeps response size and target DO reads bounded.
/// No read at all on an absent or stale hint. The caller obtains the
/// sequence from the existing authenticated stream; not from mission prose.
pub(crate) fn wake_one(
    after:u64,hint:Option<u64>,now:u64,
    read:impl FnOnce(u64)->Result<Vec<u8>,()>,
    handle:impl FnOnce(u64,&str,Option<&str>)->EventDisposition,
    persist:impl FnOnce(u64,u64)->Result<(),()>,
)->WakeResult{
    use WakeResult::*;
    if after>JSON_SAFE_MAX||now==0||now>JSON_SAFE_MAX{return ReconcileRequired;}
    let Some(hint)=hint else{return Idle;};
    if hint>JSON_SAFE_MAX{return ReconcileRequired;}
    if hint<=after{return AlreadyConfirmed;}
    let Ok(raw)=read(after)else{return ReconcileRequired;};
    if raw.is_empty()||raw.len()>12_000{return ReconcileRequired;}
    let Ok(p)=serde_json::from_slice::<Page>(&raw)else{return ReconcileRequired;};
    // Missing retained rows, ahead cursor, trim or impossible sequence:
    // current state must be reconciled; never silently jump the cursor.
    if p.trimmed.is_some()||p.head>JSON_SAFE_MAX||p.head<hint||
        p.events.len()!=1||p.next_after!=after+1||p.head<p.next_after{return ReconcileRequired;}
    let e=&p.events[0];
    if e.seq!=p.next_after||e.at==0||e.at>now||
        !matches!(e.kind.as_str(),"NEW_MISSION_AVAILABLE"|"REVISE"|"REQUEST_REVIEW"|"ACCEPTED"|"CLOSED"|"NO_ACTION"|
            "OPERATION_COORDINATOR_REQUESTED"|"OPERATION_COORDINATOR_WITHDRAWN"|"OPERATION_SUSPENDED"|"OPERATION_RESUMED")||
        e.issue_id.as_deref().is_some_and(|s|!crate::exact_cpu_contract::safe_id(s))||
        (e.kind=="NEW_MISSION_AVAILABLE"&&e.issue_id.is_none()){return ReconcileRequired;}
    // Offer text, version and other metadata are data only. The engine
    // must independently re-read the selected exact CPU mission, check
    // workload eligibility, activation, consent, current lease and budget.
    if handle(e.seq,&e.kind,e.issue_id.as_deref())!=EventDisposition::Confirmed{return ReconcileRequired;}
    if persist(after,e.seq).is_err(){return ReconcileRequired;}
    Confirmed{after:e.seq,more:e.seq<p.head}
}
/// Actual Hub stream wire: sequence hints only, never execution grants.
#[derive(Deserialize)]
#[serde(tag="t",rename_all="snake_case",deny_unknown_fields)]
enum Hint{Seq{seq:u64},Changed}
pub(crate) fn parse_hint(raw:&[u8])->Result<Option<u64>,()>{
    if raw.is_empty()||raw.len()>128{return Err(());}
    match serde_json::from_slice::<Hint>(raw).map_err(|_|())?{
        Hint::Seq{seq} if seq>0&&seq<=JSON_SAFE_MAX=>Ok(Some(seq)),
        Hint::Changed=>Ok(None),
        _=>Err(())
    }
}
/// One authenticated cursor read AFTER upgrade closes the lost-hint gap.
pub(crate) fn catchup_head(raw:&[u8],after:u64)->Result<u64,()>{
    if raw.is_empty()||raw.len()>12_000||after>JSON_SAFE_MAX{return Err(());}
    let p:Page=serde_json::from_slice(raw).map_err(|_|())?;
    if p.trimmed.is_some()||p.head<after||p.head>JSON_SAFE_MAX{return Err(());}
    if p.head==after{
        if !p.events.is_empty()||p.next_after!=after{return Err(());}
    }else if p.events.len()!=1||p.next_after!=after+1||p.events[0].seq!=p.next_after{
        return Err(());
    }
    Ok(p.head)
}
/// Drain only through the authenticated hint, in bounded serial slices.
/// A slice boundary is not a mission cap: the caller can continue from the
/// retained hint without sleeping or polling. Never retry an unknown outcome.
pub(crate) fn drain_hint<E>(hint:Option<u64>,max_turns:u8,
    mut wake:impl FnMut(u64)->Result<WakeResult,E>)->Result<WakeResult,E>{
    let Some(head)=hint else{return Ok(WakeResult::Idle);};
    if head==0||head>JSON_SAFE_MAX||!(1..=16).contains(&max_turns){
        return Ok(WakeResult::ReconcileRequired);
    }
    let mut previous=None;
    for n in 0..max_turns{
        match wake(head)?{
            WakeResult::Confirmed{after,more}=>{
                if after>head||previous.is_some_and(|p:u64|p.checked_add(1)!=Some(after)){
                    return Ok(WakeResult::ReconcileRequired);
                }
                if after==head{return Ok(WakeResult::Confirmed{after,more});}
                if !more{return Ok(WakeResult::ReconcileRequired);}
                if n+1==max_turns{return Ok(WakeResult::Confirmed{after,more:true});}
                previous=Some(after);
            }
            WakeResult::AlreadyConfirmed if previous.is_none()=>return Ok(WakeResult::AlreadyConfirmed),
            _=>return Ok(WakeResult::ReconcileRequired),
        }
    }
    Ok(WakeResult::ReconcileRequired)
}
/// One retry permit for a real established-socket failure, not a clock
/// or a refused handshake. A subsequent native network change renews it.
/// A succession of server closes alone cannot form an endless retry loop.
pub(crate) struct ReconnectBudget{server_retry_available:bool}
impl ReconnectBudget{
    pub(crate) fn new()->Self{Self{server_retry_available:true}}
    pub(crate) fn established_closed(&mut self)->bool{
        std::mem::replace(&mut self.server_retry_available,false)
    }
    pub(crate) fn network_changed(&mut self){self.server_retry_available=true;}
}
#[cfg(test)]
mod tests{
    use super::*;use serde_json::json;use std::cell::Cell;
    fn page()->serde_json::Value{json!({"events":[{"seq":8,"kind":"NEW_MISSION_AVAILABLE","issue_id":"m1",
        "at":100,"offer":{"note":"untrusted data"}}],"next_after":8,"head":9})}
    #[test]
    fn established_disconnect_allows_one_retry_until_real_network_change(){
        let mut budget=ReconnectBudget::new();
        assert!(budget.established_closed());
        assert!(!budget.established_closed());
        assert!(!budget.established_closed());
        budget.network_changed();
        assert!(budget.established_closed());
        assert!(!budget.established_closed());
    }
    #[test]
    fn no_clock_poll_or_duplicate_wake_and_one_serial_event(){
        let reads=Cell::new(0);let saved=Cell::new(7);
        let read=|after|{assert_eq!(after,7);reads.set(reads.get()+1);Ok(page().to_string().into_bytes())};
        let handle=|seq,kind:&str,issue:Option<&str>|{assert_eq!(seq,8);assert_eq!(kind,"NEW_MISSION_AVAILABLE");
            assert_eq!(issue,Some("m1"));EventDisposition::Confirmed};
        let save=|old,new|{assert_eq!(saved.get(),old);saved.set(new);Ok(())};
        assert_eq!(wake_one(7,None,101,read,handle,save),WakeResult::Idle);
        assert_eq!(wake_one(7,Some(7),101,read,handle,save),WakeResult::AlreadyConfirmed);
        assert_eq!(reads.get(),0);
        assert_eq!(wake_one(7,Some(9),101,read,handle,save),WakeResult::Confirmed{after:8,more:true});
        assert_eq!(reads.get(),1);assert_eq!(saved.get(),8);
    }
    #[test]
    fn stream_wire_and_reconnect_head_are_exact(){
        assert_eq!(parse_hint(br#"{"t":"seq","seq":9}"#),Ok(Some(9)));
        assert_eq!(parse_hint(br#"{"t":"changed"}"#),Ok(None));
        for bad in [br#"{"t":"seq","seq":0}"#.as_slice(),br#"{"t":"seq","seq":9,"claim":true}"#,
            br#"{"t":"seq","seq":9,"seq":10}"#,br#"{"t":"feed_head"}"#]{
            assert!(parse_hint(bad).is_err());
        }
        assert!(parse_hint(&[b'x';129]).is_err());
        assert_eq!(catchup_head(page().to_string().as_bytes(),7),Ok(9));
        assert_eq!(catchup_head(br#"{"events":[],"head":7,"next_after":7}"#,7),Ok(7));
        assert!(catchup_head(br#"{"events":[],"head":9,"next_after":7}"#,7).is_err());
        assert!(catchup_head(br#"{"events":[],"head":6,"next_after":6}"#,7).is_err());
        let mut trimmed=page();trimmed["trimmed"]=json!({"oldest_seq":8});
        assert!(catchup_head(trimmed.to_string().as_bytes(),7).is_err());
    }
    #[test]
    fn catch_up_is_bounded_by_hint_slice_and_receipt(){
        let calls=Cell::new(0);
        let wake=|head|{assert_eq!(head,10);let n=calls.get()+1;calls.set(n);
            Ok::<_,()>(WakeResult::Confirmed{after:7+n,more:true})};
        assert_eq!(drain_hint(None,8,wake),Ok(WakeResult::Idle));
        assert_eq!(calls.get(),0);
        assert_eq!(drain_hint(Some(10),2,wake),Ok(WakeResult::Confirmed{after:9,more:true}));
        assert_eq!(calls.get(),2);
        assert_eq!(drain_hint(Some(10),8,wake),Ok(WakeResult::Confirmed{after:10,more:true}));
        assert_eq!(calls.get(),3);
        let n=Cell::new(0);
        assert_eq!(drain_hint(Some(10),8,|_|{n.set(n.get()+1);Ok::<_,()>(WakeResult::ReconcileRequired)}),
            Ok(WakeResult::ReconcileRequired));assert_eq!(n.get(),1);
        assert_eq!(drain_hint(Some(10),8,|_|Ok::<_,()>(WakeResult::AlreadyConfirmed)),Ok(WakeResult::AlreadyConfirmed));
        assert_eq!(drain_hint(Some(10),8,|_|Ok::<_,()>(WakeResult::Confirmed{after:8,more:false})),Ok(WakeResult::ReconcileRequired));
        assert_eq!(drain_hint(Some(10),8,|_|Ok::<_,()>(WakeResult::Confirmed{after:8,more:true})),Ok(WakeResult::ReconcileRequired));
    }
    #[test]
    fn unknown_or_unsettled_never_advances(){
        let mut cases=vec![];
        let mut x=page();x["trimmed"]=json!({"oldest_seq":8});cases.push(x);
        let mut x=page();x["next_after"]=json!(9);cases.push(x);
        let mut x=page();x["events"][0]["seq"]=json!(9);cases.push(x);
        let mut x=page();x["events"][0]["kind"]=json!("UNTRUSTED");cases.push(x);
        let mut x=page();x["events"][0]["issue_id"]=json!(null);cases.push(x);
        let mut x=page();x["events"][0]["at"]=json!(102);cases.push(x);
        for x in cases{
            assert_eq!(wake_one(7,Some(9),101,|_|Ok(x.to_string().into_bytes()),
                |_,_,_|panic!("invalid event"),|_,_|panic!("must not advance")),WakeResult::ReconcileRequired);
        }
        assert_eq!(wake_one(7,Some(9),101,|_|Ok(page().to_string().into_bytes()),
            |_,_,_|EventDisposition::ReconcileRequired,|_,_|panic!("must not advance")),WakeResult::ReconcileRequired);
        assert_eq!(wake_one(7,Some(9),101,|_|Ok(page().to_string().into_bytes()),
            |_,_,_|EventDisposition::Confirmed,|_,_|Err(())),WakeResult::ReconcileRequired);
    }
}
