//! The owner's daily CPU agreement: up to `daily` CPU microseconds in each
//! UTC day, until the agreement's end. The existing durable device window
//! carries it -- one UTC day, one window -- so the window's own cumulative
//! debit is the enforcement and no new ledger format is needed. Nothing here
//! grants work, reads a credential or talks to the Hub.
use crate::{Budget,Candidate,Phase};
use crate::admission::JSON_SAFE_MAX;
use super::{DeviceWindow,Sample};
use super::snapshot::Result;

pub(crate) const DAY_MS:u64=86_400_000;

/// The UTC day that contains `now`, cut at the agreement's end.
pub(crate) fn utc_day(now:u64,until:u64)->Option<(u64,u64)>{
    if now==0||now>JSON_SAFE_MAX{return None;}
    let start=now/DAY_MS*DAY_MS;
    let end=start.checked_add(DAY_MS)?.min(until);
    (end>now&&end<=JSON_SAFE_MAX).then_some((start,end))
}
/// The start of the next UTC day: when a used-up day is asked again.
pub fn next_day(now:u64)->Option<u64>{
    if now==0||now>JSON_SAFE_MAX{return None;}
    Some((now/DAY_MS).checked_add(1)?.checked_mul(DAY_MS)?)
}
/// The facts one durable window gives the day rule. `settled` is the trusted
/// adapter's answer that every retained result has its exact positive receipt
/// and that no stopped lease still fences a new claim.
#[derive(Clone,Copy)]
pub(crate) struct DayView{
    pub(crate) start_ms:u64,pub(crate) end_ms:u64,pub(crate) remaining:u64,
    pub(crate) max_leases:usize,pub(crate) leases:usize,pub(crate) last_now_ms:u64,
    pub(crate) pending_claim:bool,pub(crate) active:bool,pub(crate) settled:bool,
}
/// What to do with the day, decided from the window alone.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum DayPlan{
    /// Today's window is in place and has CPU left.
    Today,
    /// Replace the window with this day; archive the old one first.
    Open{start_ms:u64,end_ms:u64,cpu_us:u64,slots:usize},
    /// Today's allowance is spent: ask again at the next UTC day.
    UsedUp{retry_at_ms:u64},
    /// A unit, a pending claim or an unreturned result comes first.
    Waiting,
    /// The clock went back, or the agreement is over.
    Refused,
}
pub(crate) fn plan(v:&DayView,now:u64,until:u64,daily:u64)->DayPlan{
    use DayPlan::*;
    if now==0||now>JSON_SAFE_MAX||daily==0||daily>JSON_SAFE_MAX||until>JSON_SAFE_MAX{return Refused;}
    // A clock that went back is never trusted for a new window or a debit.
    if now<v.last_now_ms||now<v.start_ms{return Refused;}
    let Some((start,end))=utc_day(now,until)else{return Refused;};
    let is_day=v.start_ms%DAY_MS==0&&v.end_ms.saturating_sub(v.start_ms)<=DAY_MS;
    if is_day&&v.start_ms==start{
        // One window per day: never a second one, even when it was cut short.
        if now>=v.end_ms||v.remaining==0{return UsedUp{retry_at_ms:next_day(now).unwrap_or_else(|| now.saturating_add(DAY_MS))};}
        // A window that allows more than the agreement is not this rule's.
        if v.remaining>daily{return Refused;}
        return Today;
    }
    // A day window from a later day means the clock went back.
    if is_day&&v.start_ms>start{return Refused;}
    // A window that begins after this day ends comes from the future.
    if !is_day&&v.start_ms>=end{return Refused;}
    if v.pending_claim||v.active||!v.settled{return Waiting;}
    // A window from Connect (or an old installation) is adopted. What it spent
    // on an earlier day is not of this day: untouched since midnight, the day
    // opens in full, else a window that is spent would never open again. Used
    // on this day it carries only what it still leaves.
    let cpu_us=if is_day||v.last_now_ms<start{daily}else{daily.min(v.remaining)};
    if cpu_us==0{return UsedUp{retry_at_ms:next_day(now).unwrap_or_else(|| now.saturating_add(DAY_MS))};}
    Open{start_ms:start,end_ms:end,cpu_us,slots:v.max_leases.max(v.leases.saturating_add(1))}
}
/// What is known of a result that this computer sent, or meant to send.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Word{
    /// The Hub's receipt. Seen once it is kept here and never asked for again:
    /// the Hub forgets it after 48 hours, a computer may be off for longer.
    Receipt,
    /// The Hub was asked and knows no receipt.
    NoneKnown,
    /// Nobody answered.
    Silence,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Owed{
    /// Done, with its receipt.
    Settled,
    /// Its answer is lost: never counted as done, its time stays spent, it can
    /// not run or be sent again, and it holds the computer no longer.
    Lost,
    /// Ask again later.
    Waits,
}
/// How long after a lease nothing about it can still be on its way.
pub const AFTER_LEASE_MS:u64=120_000;
/// The one rule for a job of an earlier day, on every platform (ATLAS
/// MAIL-12898048). Only the Hub's own word after the end of the lease makes a
/// result lost: before that it may still arrive, and silence is no word.
pub fn owed(lease_end_ms:u64,now:u64,word:Word)->Owed{
    match word{
        Word::Receipt=>Owed::Settled,
        Word::NoneKnown if now>=lease_end_ms.saturating_add(AFTER_LEASE_MS)=>Owed::Lost,
        _=>Owed::Waits,
    }
}
/// What the run host says about the day.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum DayOutcome{
    /// The day's window is open and has CPU left.
    Open,
    /// The day's allowance is spent; it opens again at this UTC time.
    UsedUp{retry_at_ms:u64},
    /// A unit, a pending claim or an unreturned result must finish first.
    Waiting,
    /// The clock went back, or the agreement is over.
    Refused,
}
/// Match exact authenticated candidates, without comparing every pair.
/// Lease is only a lookup key: every field of the receipt must still match.
/// Duplicate, missing, foreign or contradictory evidence fails closed.
pub(crate) fn exact_renewal_candidates(current:&[Candidate],verified:&[Candidate])->bool{
    if current.len()!=verified.len(){return false;}
    let mut by_lease=std::collections::BTreeMap::new();
    for v in verified{
        if by_lease.insert(v.attempt.scope.lease.as_str(),v).is_some(){return false;}
    }
    current.iter().all(|c|by_lease.remove(c.attempt.scope.lease.as_str())==Some(c))&&by_lease.is_empty()
}
/// Exact positive receipts for every retained result, no live unit and no
/// pending claim. A proven stopped lease without a receipt still fences a new
/// window until its original lease expires; a receipted result is settled.
fn settled(w:&DeviceWindow,now:u64,current:&[Candidate],verified:&[Candidate])->bool{
    if w.claim_hold.is_some()||w.leases.values().any(|c|c.active.is_some()){return false;}
    if !exact_renewal_candidates(current,verified){return false;}
    w.leases.values().all(|c|match &c.candidate{
        Some(candidate)=>candidate.attempt.scope.expires_at_ms<=w.starts_at_ms||
            verified.iter().any(|v|v==candidate),
        None=>c.phase==Phase::Ready&&c.last_id>0&&c.scope.expires_at_ms<=now,
    })
}
/// The few durable operations the day rule needs from one device store.
/// Each store keeps its own file format and lock; the rule above is one.
pub(crate) trait DayLedger{
    fn day_window(&self)->&DeviceWindow;
    fn day_window_mut(&mut self)->&mut DeviceWindow;
    fn day_candidates_since_start(&self)->Result<Vec<Candidate>>;
    /// The original staged return bytes for this candidate are present.
    fn day_staged(&self,c:&Candidate)->Result<bool>;
    /// Preserve the exact committed bytes before any replacement.
    fn day_archive(&mut self)->Result<()>;
    fn day_persist(&mut self)->Result<()>;
}
/// `verified` holds every result the Hub has a receipt for, and every one it
/// says it has none for after the lease is over: that one is lost, not owed.
/// Open (or adopt) the UTC day's window, under the store's exclusive lock.
/// The old snapshot is archived and read back before the new one is written,
/// so a crash between the two resumes with the old debit still committed.
pub(crate) fn open<L:DayLedger>(l:&mut L,now:u64,until:u64,daily:u64,verified:&[Candidate])->Result<DayOutcome>{
    let current=l.day_candidates_since_start()?;
    let mut staged=true;
    // A result that was never written down for sending, and whose lease is over,
    // can never be sent: it is lost, its time stays spent, and it holds no day.
    for c in &current{if c.attempt.scope.expires_at_ms>now&&!l.day_staged(c)?{staged=false;}}
    let view={
        let w=l.day_window();
        DayView{start_ms:w.starts_at_ms,end_ms:w.expires_at_ms,remaining:w.remaining.compute_units,
            max_leases:w.max_leases,leases:w.leases.len(),last_now_ms:w.last_now_ms,
            pending_claim:w.claim_hold.is_some(),active:w.leases.values().any(|c|c.active.is_some()),
            settled:staged&&settled(w,now,&current,verified)}
    };
    match plan(&view,now,until,daily){
        DayPlan::Today=>Ok(DayOutcome::Open),
        DayPlan::UsedUp{retry_at_ms}=>Ok(DayOutcome::UsedUp{retry_at_ms}),
        DayPlan::Waiting=>Ok(DayOutcome::Waiting),
        DayPlan::Refused=>Ok(DayOutcome::Refused),
        DayPlan::Open{start_ms,end_ms,cpu_us,slots,..}=>{
            l.day_archive()?;
            let w=l.day_window_mut();
            w.starts_at_ms=start_ms;w.expires_at_ms=end_ms;w.last_now_ms=now;
            w.remaining=Budget{compute_units:cpu_us,ai_tokens:0};
            w.compute_sample=Sample::default();w.ai_sample=Sample::default();
            w.max_leases=slots;
            l.day_persist()?;
            Ok(DayOutcome::Open)
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    const D:u64=DAY_MS;
    const DAY10:u64=10*D;
    fn view(start:u64,end:u64,remaining:u64)->DayView{
        DayView{start_ms:start,end_ms:end,remaining,max_leases:1,leases:0,last_now_ms:start,
            pending_claim:false,active:false,settled:true}
    }
    #[test]
    fn the_day_changes_at_the_second(){
        let yesterday=view(DAY10-D,DAY10,100);
        assert_eq!(plan(&yesterday,DAY10-1,DAY10+D,3600),DayPlan::Today);
        assert_eq!(plan(&yesterday,DAY10,DAY10+D,3600),
            DayPlan::Open{start_ms:DAY10,end_ms:DAY10+D,cpu_us:3600,slots:1});
        assert_eq!(plan(&yesterday,DAY10+1,DAY10+D,3600),
            DayPlan::Open{start_ms:DAY10,end_ms:DAY10+D,cpu_us:3600,slots:1});
        // The agreement's end cuts the day; a day past it is refused.
        assert_eq!(plan(&yesterday,DAY10,DAY10+1000,3600),
            DayPlan::Open{start_ms:DAY10,end_ms:DAY10+1000,cpu_us:3600,slots:1});
        assert_eq!(plan(&yesterday,DAY10,DAY10,3600),DayPlan::Refused);
    }
    #[test]
    fn a_clock_that_went_back_opens_nothing(){
        let mut v=view(DAY10,DAY10+D,100);v.last_now_ms=DAY10+5000;
        assert_eq!(plan(&v,DAY10+4999,DAY10+D,3600),DayPlan::Refused);
        // A day window from a later day: the clock is behind it.
        assert_eq!(plan(&view(DAY10+D,DAY10+2*D,100),DAY10+1,DAY10+3*D,3600),DayPlan::Refused);
        // A Connect window that starts after this day ends is from the future.
        assert_eq!(plan(&view(DAY10+D+5,DAY10+40*D,100),DAY10+1,DAY10+3*D,3600),DayPlan::Refused);
        // A window that allows more than the agreement is not trusted.
        assert_eq!(plan(&view(DAY10,DAY10+D,5000),DAY10+1,DAY10+D,3600),DayPlan::Refused);
    }
    #[test]
    fn one_day_is_one_window_even_after_two_starts(){
        let v=view(DAY10,DAY10+D,100);
        for now in [DAY10,DAY10+1,DAY10+D/2,DAY10+D-1]{
            assert_eq!(plan(&v,now,DAY10+D,3600),DayPlan::Today,"{now}");
        }
        // A window cut short by the agreement is still today's one.
        assert_eq!(plan(&view(DAY10,DAY10+1000,100),DAY10+1,DAY10+D,3600),DayPlan::Today);
    }
    #[test]
    fn a_used_up_day_is_asked_again_at_the_next_one(){
        assert_eq!(plan(&view(DAY10,DAY10+D,0),DAY10+5,DAY10+D,3600),
            DayPlan::UsedUp{retry_at_ms:DAY10+D});
        // The agreement ending at the last instant of a spent day is over.
        assert_eq!(plan(&view(DAY10,DAY10+D,100),DAY10+D,DAY10+D,3600),DayPlan::Refused);
        // The next day is a fresh window, not a second one in this day.
        assert_eq!(plan(&view(DAY10,DAY10+D,0),DAY10+D,DAY10+2*D,3600),
            DayPlan::Open{start_ms:DAY10+D,end_ms:DAY10+2*D,cpu_us:3600,slots:1});
    }
    #[test]
    fn an_old_ledger_is_adopted_without_a_refill(){
        // Connect made one 30-day window: adopt it, carrying only the rest.
        let used_today=|remaining|{let mut v=view(DAY10-D/2,DAY10-D/2+30*D,remaining);v.last_now_ms=DAY10;v};
        assert_eq!(plan(&used_today(1000),DAY10+1,DAY10+D,3600),
            DayPlan::Open{start_ms:DAY10,end_ms:DAY10+D,cpu_us:1000,slots:1});
        // An old installation that already spent most of it never gets more.
        assert_eq!(plan(&used_today(100),DAY10+1,DAY10+D,3600),
            DayPlan::Open{start_ms:DAY10,end_ms:DAY10+D,cpu_us:100,slots:1});
        // Spent entirely today: the day waits for the next one, and that opens in full.
        assert_eq!(plan(&used_today(0),DAY10+1,DAY10+D,3600),DayPlan::UsedUp{retry_at_ms:DAY10+D});
        for days in [1,2,3,29,400]{
            assert_eq!(plan(&used_today(0),DAY10+days*D+1,DAY10+900*D,3600),
                DayPlan::Open{start_ms:DAY10+days*D,end_ms:DAY10+(days+1)*D,cpu_us:3600,slots:1},"{days}");
        }
        // Last touched one millisecond before midnight: nothing of this day is spent.
        let mut v=used_today(0);v.last_now_ms=DAY10-1;
        assert_eq!(plan(&v,DAY10,DAY10+D,3600),DayPlan::Open{start_ms:DAY10,end_ms:DAY10+D,cpu_us:3600,slots:1});
        // A settled window from an earlier day keeps all of its slots.
        let mut old=view(DAY10-D,DAY10,100);old.max_leases=5;old.leases=4;
        assert_eq!(plan(&old,DAY10+1,DAY10+D,3600),
            DayPlan::Open{start_ms:DAY10,end_ms:DAY10+D,cpu_us:3600,slots:5});
    }
    #[test]
    fn nothing_opens_while_a_unit_claim_or_result_is_unsettled(){
        let mut v=view(DAY10-D,DAY10,100);v.pending_claim=true;
        assert_eq!(plan(&v,DAY10+1,DAY10+D,3600),DayPlan::Waiting);
        let mut v=view(DAY10-D,DAY10,100);v.active=true;
        assert_eq!(plan(&v,DAY10+1,DAY10+D,3600),DayPlan::Waiting);
        let mut v=view(DAY10-D,DAY10,100);v.settled=false;
        assert_eq!(plan(&v,DAY10+1,DAY10+D,3600),DayPlan::Waiting);
    }
    #[test]
    fn only_the_hubs_word_after_the_lease_makes_a_result_lost(){
        let end=1000;let after=end+AFTER_LEASE_MS;
        for now in [0,end,after-1,after,after+49*3_600_000,u64::MAX]{
            assert_eq!(owed(end,now,Word::Receipt),Owed::Settled);
            assert_eq!(owed(end,now,Word::Silence),Owed::Waits);
            assert_eq!(owed(end,now,Word::NoneKnown),if now>=after{Owed::Lost}else{Owed::Waits},"{now}");
        }
        assert_eq!(owed(u64::MAX,u64::MAX-1,Word::NoneKnown),Owed::Waits);
    }
    #[test]
    fn exact_candidates_are_matched_by_all_fields(){
        let c=Candidate{attempt:crate::Attempt{scope:crate::Scope{mission:"m".into(),agent:"a".into(),
            node:"n".into(),lease:"l".into(),epoch:1,expires_at_ms:100},id:1,reservation:Budget{compute_units:20,ai_tokens:0}},
            policy_revision:Some(1),artifact_sha256:[1;32]};
        assert!(exact_renewal_candidates(&[c.clone()],&[c.clone()]));
        let mut other=c.clone();other.artifact_sha256=[2;32];
        assert!(!exact_renewal_candidates(&[c.clone()],&[other]));
        assert!(!exact_renewal_candidates(&[c.clone()],&[]));
        assert!(!exact_renewal_candidates(&[c.clone()],&[c.clone(),c.clone()]));
    }
}
