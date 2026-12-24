//! What the desktop shell learns from one Connect attempt (3209, GLOBAL BAR
//! G3: every pairing state has its own sentence). The host prints exactly one
//! `RESULT <code>` line; the shell owns the wording. Pure, so every case is
//! tested off Windows.
/// Local evidence read AFTER the attempt, never inferred from the error.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum After{
    /// No receipt or exchange intent on disk: nothing was sent to the Hub's
    /// token endpoint, so the owner may simply press Connect again.
    NothingExchanged,
    /// A sealed receipt exists but the local allocation ledger does not.
    PairedWithoutLedger,
    /// Receipt and ledger are both present.
    Paired,
    /// An intent without a sealed receipt, or any state that is not clean:
    /// the Hub may already know this device. Never retry silently.
    Unclear,
}
pub fn result_code(ok:bool,cancelled:bool,after:After)->&'static str{
    match (ok,after){
        (true,After::Paired)=>"connected",
        (false,After::Paired)=>"already_connected",
        (_,After::PairedWithoutLedger)=>"setup_incomplete",
        (false,After::NothingExchanged)=>if cancelled{"cancelled"}else{"not_connected"},
        // ok without a receipt and ledger on disk is a contradiction.
        (true,After::NothingExchanged)|(_,After::Unclear)=>"uncertain",
    }
}
/// The end of the first local window. The owner agreed to at most `owner` (30 days by this computer's clock); the two
/// credentials end 30 days after the pairing by the Hub's clock. A computer whose clock is ahead would ask for more
/// than they last: then the earliest end counts. It never gives more than any of the three.
pub fn first_window_end(owner:u64,node_credential:u64,agent_credential:u64,now:u64)->Option<u64>{
    let end=owner.min(node_credential).min(agent_credential);
    (now>0&&end>now).then_some(end)
}
/// May the owner's yes be written on this computer? Its ledger has to be there, readable, and of this Node. A day that is over or used
/// up, and a job that is not settled yet, are no reason against it: each of them has its own rule, and all of them pass.
#[cfg(windows)]
pub fn a_yes_may_be_written(ledger:&aegis_node_core::device::windows_runtime::WorkerInspection)->bool{
    use aegis_node_core::device::windows_runtime::WorkerInspection::*;
    match ledger{
        InspectedDisabled{..}|ClosedWindow|NoCapacity|CandidatePending|RecoveryRequired=>true,
        UnverifiedInstallation|WrongNode|ImageUnverified=>false,
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[cfg(windows)]
    #[test]fn a_yes_is_written_again_on_any_later_day(){
        use aegis_node_core::device::windows_runtime::WorkerInspection::*;
        for w in [InspectedDisabled{remaining_cpu_us:1,expires_at_ms:2},ClosedWindow,NoCapacity,CandidatePending,RecoveryRequired]{assert!(a_yes_may_be_written(&w),"{w:?}");}
        for w in [UnverifiedInstallation,WrongNode,ImageUnverified]{assert!(!a_yes_may_be_written(&w),"{w:?}");}
    }
    #[test]fn a_clock_that_is_ahead_shortens_the_first_window_and_does_not_end_the_setup(){
        const D:u64=86_400_000;let hub=1_798_000_000_000u64;
        // Seen on a PC 90 s ahead, 39 s from the click to the credentials.
        let (pc_start,pc_now,cred)=(hub-39_000+90_000,hub+90_000,hub+30*D);
        assert!(pc_start+30*D>cred);
        assert_eq!(first_window_end(pc_start+30*D,cred,cred,pc_now),Some(cred));
        // A right clock and a slow one keep the owner's own end.
        for off in [0u64,90_000]{let s=hub-39_000-off;assert_eq!(first_window_end(s+30*D,cred,cred,hub-off),Some(s+30*D));}
        assert_eq!(first_window_end(hub+D,cred,hub+5,hub),Some(hub+5),"the agent key may end first");
        for end in [hub,hub-1,0]{assert_eq!(first_window_end(hub+D,end,cred,hub),None);}
        assert_eq!(first_window_end(hub+D,cred,cred,0),None);
    }
    #[test]fn connected_needs_success_and_local_evidence(){
        for after in [After::NothingExchanged,After::PairedWithoutLedger,After::Unclear]{
            for cancelled in [false,true]{assert_ne!(result_code(true,cancelled,after),"connected");}
        }
        assert_eq!(result_code(true,false,After::Paired),"connected");
        assert_eq!(result_code(false,false,After::Paired),"already_connected");
    }
    #[test]fn retry_is_offered_only_when_nothing_was_exchanged(){
        assert_eq!(result_code(false,true,After::NothingExchanged),"cancelled");
        assert_eq!(result_code(false,false,After::NothingExchanged),"not_connected");
        for cancelled in [false,true]{
            assert_eq!(result_code(false,cancelled,After::Unclear),"uncertain");
            assert_eq!(result_code(false,cancelled,After::PairedWithoutLedger),"setup_incomplete");
        }
        assert_eq!(result_code(true,false,After::NothingExchanged),"uncertain");
    }
}
