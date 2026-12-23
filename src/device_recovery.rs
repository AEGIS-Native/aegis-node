//! What a cut left behind on a computer whose store has one lock and whose
//! worker dies with its host (Windows, a phone). Pure decisions; the store
//! writes them.
//! The rule is the shared one of `device_day`: time decides, nothing is
//! guessed, nothing runs twice, what was reserved stays spent.
use super::{DeviceWindow,Phase,day::AFTER_LEASE_MS};
use crate::Attempt;

/// The Hub gives no longer lease than this (its `lease_ms`).
pub(crate) const LONGEST_LEASE_MS:u64=30*60_000;

#[derive(Debug,PartialEq,Eq)]
pub(crate) enum Cut{
    /// Nothing was cut off.
    Nothing,
    /// The Hub's lease may still stand: come back then.
    Until(u64),
    /// Over: these units count as stopped, this claim is given up.
    Over{units:Vec<Attempt>,claim:Option<String>},
}
/// Called with the store's lock in hand, by a host that runs no unit itself.
pub(crate) fn cut(w:&DeviceWindow,now:u64)->Cut{
    let units:Vec<Attempt>=w.leases.values().filter_map(|c|c.active.clone()).collect();
    let mut until=units.iter().map(|a|a.scope.expires_at_ms).max().unwrap_or(0);
    if w.claim_hold.is_some(){until=until.max(w.last_now_ms.saturating_add(LONGEST_LEASE_MS));}
    if until==0{
        // A stopped unit whose lease could not be given back: no other job until it is over.
        return match w.leases.values().filter(|c|c.phase==Phase::Ready&&c.last_id>0&&c.candidate.is_none())
            .map(|c|c.scope.expires_at_ms).max(){Some(t) if t>now=>Cut::Until(t),_=>Cut::Nothing};
    }
    let until=until.saturating_add(AFTER_LEASE_MS);
    if now<until{return Cut::Until(until);}
    Cut::Over{units,claim:w.claim_hold.as_ref().map(|h|h.key.clone())}
}
#[cfg_attr(not(windows),allow(dead_code))]
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum Closed{Returned,Lost}
/// How the message that began a job ends.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum EventEnd{
    /// Its result has the Hub's receipt.
    Returned,
    /// It was begun and will bring nothing more: on to the next message.
    Over,
    /// Nothing was begun for it: it is read again.
    Again,
    /// Not decided yet.
    Open,
}
/// `closed` says how the result of a lease ended.
#[cfg_attr(not(windows),allow(dead_code))]
pub(crate) fn event_end(w:&DeviceWindow,mission:&str,returned:bool,given_up:bool,closed:impl Fn(&str)->Option<Closed>)->EventEnd{
    if returned{return EventEnd::Returned;}
    if w.claim_hold.is_some()||w.leases.values().any(|c|c.active.is_some()){return EventEnd::Open;}
    if given_up{return EventEnd::Over;}
    let mut end=EventEnd::Again;
    for c in w.leases.values().filter(|c|c.scope.mission==mission){
        if c.candidate.is_some(){
            match closed(&c.scope.lease){
                Some(Closed::Lost)=>end=EventEnd::Over,
                // Returned, and not for this message: an earlier one of the same mission.
                Some(Closed::Returned)=>{},
                None=>return EventEnd::Open,
            }
        }else if c.phase==Phase::Ready&&c.last_id>0{end=EventEnd::Over;}
        else{return EventEnd::Open;}
    }
    end
}
#[cfg(test)]
mod tests{
    use super::*;
    use super::super::ClaimHold;
    use crate::{Budget,Core,Scope,Candidate};
    const LEASE_END:u64=5_000_000;
    fn b(c:u64)->Budget{Budget{compute_units:c,ai_tokens:0}}
    fn window()->DeviceWindow{DeviceWindow::new("n".into(),b(100),100,90_000_000,9).unwrap()}
    fn scope(lease:&str)->Scope{Scope{mission:"m".into(),agent:"a".into(),node:"n".into(),lease:lease.into(),epoch:1,expires_at_ms:LEASE_END}}
    fn lease(w:&mut DeviceWindow,name:&str,phase:Phase)->Attempt{
        let a=Attempt{scope:scope(name),id:1,reservation:b(20)};
        let mut c=Core::new(a.scope.clone(),b(20)).unwrap();
        c.last_id=1;c.phase=phase;
        if phase==Phase::Running{c.active=Some(a.clone());}
        if phase==Phase::Candidate{c.candidate=Some(Candidate{attempt:a.clone(),artifact_sha256:[1;32],policy_revision:Some(1)});}
        w.leases.insert(name.into(),c);a
    }
    fn hold(w:&mut DeviceWindow){
        w.claim_hold=Some(ClaimHold{key:"claim_k".into(),mission:"m".into(),agent:"a".into(),policy_revision:1,required:b(20)});
    }
    #[test]fn a_cut_unit_is_over_only_when_its_lease_is(){
        let mut w=window();assert_eq!(cut(&w,200),Cut::Nothing);
        lease(&mut w,"done",Phase::Candidate);assert_eq!(cut(&w,200),Cut::Nothing);
        // Stopped: until its lease is over, or the Hub has it back.
        lease(&mut w,"stopped",Phase::Ready);
        assert_eq!((cut(&w,200),cut(&w,LEASE_END)),(Cut::Until(LEASE_END),Cut::Nothing));
        assert!(w.lease_given_back("done",300).is_err()&&w.lease_given_back("none",300).is_err());
        w.lease_given_back("stopped",300).unwrap();assert_eq!(cut(&w,300),Cut::Nothing);
        let a=lease(&mut w,"cut",Phase::Running);let over=LEASE_END+AFTER_LEASE_MS;
        assert_eq!(cut(&w,over-1),Cut::Until(over));
        assert_eq!(cut(&w,over),Cut::Over{units:vec![a],claim:None});
    }
    #[test]fn a_claim_without_an_answer_waits_for_the_longest_lease(){
        let mut w=window();w.last_now_ms=1_000;hold(&mut w);
        let over=1_000+LONGEST_LEASE_MS+AFTER_LEASE_MS;
        assert_eq!(cut(&w,over-1),Cut::Until(over));
        assert_eq!(cut(&w,over),Cut::Over{units:vec![],claim:Some("claim_k".into())});
    }
    #[test]fn a_message_is_never_worked_on_twice_and_never_holds_for_ever(){
        let end=|w:&DeviceWindow,given_up,closed|event_end(w,"m",false,given_up,|_|closed);
        let mut w=window();
        assert_eq!(event_end(&w,"m",true,false,|_|None),EventEnd::Returned);
        assert_eq!(end(&w,false,None),EventEnd::Again,"nothing was begun");
        assert_eq!(end(&w,true,None),EventEnd::Over,"its claim was given up");
        hold(&mut w);assert_eq!(end(&w,true,None),EventEnd::Open);w.claim_hold=None;
        lease(&mut w,"l",Phase::Running);assert_eq!(end(&w,false,None),EventEnd::Open);
        lease(&mut w,"l",Phase::Ready);assert_eq!(end(&w,false,None),EventEnd::Over,"cut in the middle: charged, no result");
        lease(&mut w,"l",Phase::Candidate);assert_eq!(end(&w,false,Some(Closed::Lost)),EventEnd::Over,"its answer is lost");
        assert_eq!(end(&w,false,Some(Closed::Returned)),EventEnd::Again,"an earlier message of the same mission");
        assert_eq!(end(&w,false,None),EventEnd::Open,"a result still owed");
        // Another mission's leases say nothing about this message.
        assert_eq!(event_end(&w,"other",false,false,|_|Some(Closed::Lost)),EventEnd::Again);
    }
}
