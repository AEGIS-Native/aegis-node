//! The `run` host: the order and the retry rules of the Windows run contract
//! (WINDOWS_RUN_CONTRACT_V1), as one small pure state machine and a driver
//! over calls that can be faked.
//!
//! Every decision is here, so it is tested on Linux with a fake clock and a
//! fake host: which line is printed when, that no line is printed twice while
//! nothing changes, that Stop wins in every state, and that no call which can
//! claim a unit is made outside `ready`. The Windows binary only performs the
//! calls this module asks for.
//!
//! Lines on stdout:
//!   STATE measuring N / ready / working / gave_way / not_accepting CODE
//!   RESULT stopped | RESULT CODE   (the last line)

use aegis_node_core::next_look;
/// One line the contract lets the host print. State lines are printed only
/// when the state changes; RESULT is printed once and ends the host.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Line{
    Measuring(u8),Ready,Working,GaveWay,NotAccepting(&'static str),Result(&'static str),
}
impl Line{
    pub fn text(self)->String{
        match self{
            Self::Measuring(n)=>format!("STATE measuring {n}"),
            Self::Ready=>"STATE ready".into(),
            Self::Working=>"STATE working".into(),
            Self::GaveWay=>"STATE gave_way".into(),
            Self::NotAccepting(code)=>format!("STATE not_accepting {code}"),
            Self::Result(code)=>format!("RESULT {code}"),
        }
    }
}
/// What one permission read says. `Blocked` carries a `Blocked::code`.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Permission{Allowed,Blocked(&'static str),HubUnreachable,OnBattery,ConsentGone,
    /// The Hub answered "too many questions in this minute": no news for a person, asked again a little later.
    Slower,
    /// The day's CPU is used up; the host asks again at this UTC time.
    AllowanceUsed{retry_at_ms:u64},
    /// The end of the last job is not known yet; the host looks again then.
    LastJobOpen{retry_at_ms:u64}}
/// Did the agreement of this Start become a usable consent? The owner said yes
/// in the shell already, so a Hub that does not answer is never "refused".
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Consent{Given,HubUnreachable,Unusable,
    /// The Hub does not know this computer's key any more: removed or replaced there.
    Removed,
    /// The Hub answered and said no: a paused or stopped account, an agent key that ended alone.
    Refused,
    /// This computer's clock is more than two minutes off; asked again by itself.
    ClockWrong}
/// A stored qualification record is either used or measured again.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum RecordState{Usable,Remeasure}
/// What happened inside one event session, told from the unit path.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum UnitEvent{Working,GaveWay}
/// How one event session ended.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum StreamEnd{
    /// A job was there, but the person uses this computer; nothing was claimed.
    OwnerActive,
    /// The computer went on battery or the Hub's word changed before a claim: asked at once what is true now.
    Changed,
    /// Ok: the stream ended or the cursor moved without an unresolved event.
    Ended,
    /// Ok(ReconcileRequired): an event or receipt needs a person first.
    Unsettled,
    /// Err: the session could not finish its read or its local checks.
    Failed,
    /// The Hub answered "too many questions in this minute" and took nothing.
    Slower,
    /// The day's CPU is used up: the host asks again at this UTC time.
    AllowanceUsed{retry_at_ms:u64},
}
/// What became of the report. A Hub that answered and refused is not a Hub
/// that cannot be reached, and the person is told which of the two it is.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ReportEnd{Taken,Refused,Unreachable,Removed}
/// A turn that ended without a proven end is unsettled, unless its last step stands before every claim.
pub fn unsettled(stage:&str)->StreamEnd{
    if says_slower(stage){return StreamEnd::Slower;}
    // Nothing was sent and nothing is held. What the next question will name is asked at once, all else is a busy moment.
    if let Some(why)=stage.strip_prefix(aegis_node_core::stage::NOT_BEGUN){
        let why=why.trim_start();
        return if matches!(why,"safe.power"|"safe.consent"|"safe.consent_window"|"safe.stopped"|"no_permission"|"not_measured")||
            why.starts_with("hub_")||why.starts_with("qualification_"){StreamEnd::Changed}else{StreamEnd::OwnerActive};
    }
    match stage{"turn.idle_sample"=>StreamEnd::OwnerActive,"turn.power"=>StreamEnd::Changed,
        s if s.starts_with("hub_")=>StreamEnd::Changed,_=>StreamEnd::Unsettled}
}
/// Only the Hub's own 401 to this computer's own key says that it was removed or replaced there. The agent's key is asked in the
/// same look, and it gets the same 401 when it was ended alone or its account is paused: that is no removed computer.
pub const REMOVED:&str="hub_device_removed";
pub fn says_removed(stage:&str)->bool{
    let words:Vec<&str>=stage.split_ascii_whitespace().collect();
    matches!(words[..],["identity.node.status"|"identity.node.capacity.report","hub","401","UNAUTHENTICATED_CLAIM"])
}
/// The Hub answered and said no: a 4xx. A timeout, "too early", "too many" or a 5xx is its bad moment.
pub fn says_no(stage:&str)->bool{
    let mut words=stage.split_ascii_whitespace().skip_while(|w|*w!="hub").skip(1);
    words.next().is_some_and(|n|n.len()==3&&n.starts_with('4')&&!matches!(n,"408"|"425"|"429"))
}
/// One agent may ask 120 questions a minute. The Hub did nothing with this one.
pub fn says_slower(stage:&str)->bool{
    let mut words=stage.split_ascii_whitespace().skip_while(|w|*w!="hub").skip(1);words.next()==Some("429")
}
/// How a session ended that could not finish.
pub fn failed(stage:&str)->StreamEnd{if says_slower(stage){StreamEnd::Slower}else{StreamEnd::Failed}}
/// The same three answers when the owner's yes is made ready, whichever of its two looks at the Hub was refused.
pub fn no_consent(stage:&str)->Consent{
    match unanswered(stage){Permission::HubUnreachable|Permission::Slower=>Consent::HubUnreachable,Permission::Blocked(REMOVED)=>Consent::Removed,_=>Consent::Refused}
}
/// What to say when a question brought no permission: the Hub's own no is not a Hub that can not be reached.
pub fn unanswered(stage:&str)->Permission{
    if says_removed(stage){Permission::Blocked(REMOVED)}else if says_no(stage){Permission::Blocked("hub_refused")}else if says_slower(stage){Permission::Slower}else{Permission::HubUnreachable}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Input{
    Consent(Consent),Record(RecordState),Measuring(u8),Measured(&'static str),Reported(ReportEnd),
    Permission(Permission),Unit(UnitEvent),StreamEnded(StreamEnd),OwnerIdle,Stopped,
}
/// The one call the host makes next.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Act{
    Consent,Record,Measure,Report,CheckPermission,Stream,WaitOwnerIdle,
    /// Sleep; Some(at) = wake at that clock value and call `Machine::wake`.
    Wait(Option<u64>),Exit,None,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum Retry{Consent,Measure,Report,Check}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum State{Consent,Record,Measuring,Reporting,Checking,Ready,Working,WaitingIdle,NotAccepting,Done}

pub struct Machine{
    state:State,
    /// The last line printed: a line equal to it is dropped.
    last:Option<Line>,
    retry:Option<(u64,Retry)>,
    gave_way:bool,
    strikes:u8,
    /// Times in a row that the Hub said "too many questions".
    slower:u8,
    /// Turns in a row whose end is not known. Each start of a session first
    /// settles what its ledger can prove; only what stays open needs a person.
    unsettled:u8,
    /// When this session began and whether it brought a unit.
    opened:u64,
    worked:bool,
    /// Which computer this is, for the moment of its next look, and how many looks in a row brought nothing.
    node:String,
    empty:u32,
    /// Jobs in a row that found the person at the computer.
    busy:u32,
}
/// A session that ended before this without work did not hold: the next look follows the shared rule.
const SESSION_MIN_MS:u64=60_000;
/// "Ask again by the shared rule": 60 to 90 s, then longer, up to a quarter of an hour (aegis_node_core::next_look).
/// While the Hub's stream is open nothing is asked at all; the rule is for the times without one.
const LATER:u64=0;
const UNSETTLED_MAX:u8=3;
/// Power is looked at on this computer only; no request leaves it on battery.
const POWER_MS:u64=10_000;
impl Machine{
    pub fn new(node:&str)->Self{Self{node:node.to_owned(),empty:0,busy:0,state:State::Consent,last:None,retry:None,gave_way:false,strikes:0,slower:0,unsettled:0,opened:0,worked:false}}
    pub fn start(&self)->Act{Act::Consent}
    /// True only where a unit may be claimed (`ready`) or is running.
    pub fn may_claim(&self)->bool{matches!(self.state,State::Ready|State::Working)}
    pub fn result(&self)->Option<&'static str>{match self.last{Some(Line::Result(code))=>Some(code),_=>None}}
    fn emit(&mut self,line:Line,out:&mut Vec<Line>){
        if self.last!=Some(line){self.last=Some(line);out.push(line);}
    }
    fn blocked(&mut self,code:&'static str,retry:Option<(u64,Retry)>,now:u64,out:&mut Vec<Line>)->Act{
        self.state=State::NotAccepting;
        self.retry=retry.map(|(after,what)|(now.saturating_add(if after==LATER{self.later(code,now)}else{after}),what));
        self.emit(Line::NotAccepting(code),out);
        Act::Wait(self.retry.map(|(at,_)|at))
    }
    /// A clock that the owner sets right, or a last job that the Hub settles, is looked at every time after the short wait.
    fn later(&mut self,code:&str,now:u64)->u64{
        if matches!(code,"clock_wrong"|"recovery_required"){return next_look::until_next_look(&self.node,now,0);}
        let wait=next_look::until_next_look(&self.node,now,self.empty);self.empty=self.empty.saturating_add(1);wait
    }
    /// The next UTC day begins for every computer at the same second: each comes at its own moment of the first minute.
    fn next_day(&self,retry_at_ms:u64,now:u64)->u64{
        retry_at_ms.saturating_sub(now).saturating_add(next_look::own_moment(&self.node,retry_at_ms,60_000)).max(1)
    }
    /// One observed fact in, the lines and the one next call out.
    pub fn step(&mut self,input:Input,now:u64)->(Vec<Line>,Act){
        let mut out=Vec::new();
        if input==Input::Stopped{
            if self.state==State::Done{return (out,Act::Exit);}
            self.state=State::Done;self.retry=None;
            self.emit(Line::Result("stopped"),&mut out);
            return (out,Act::Exit);
        }
        let act=match (self.state,input){
            (State::Consent,Input::Consent(Consent::Given))=>{self.state=State::Record;Act::Record}
            (State::Consent,Input::Consent(Consent::HubUnreachable))=>
                self.blocked("hub_unreachable",Some((LATER,Retry::Consent)),now,&mut out),
            (State::Consent,Input::Consent(Consent::Removed))=>self.blocked(REMOVED,Some((LATER,Retry::Consent)),now,&mut out),
            (State::Consent,Input::Consent(Consent::Refused))=>self.blocked("hub_refused",Some((LATER,Retry::Consent)),now,&mut out),
            (State::Consent,Input::Consent(Consent::ClockWrong))=>
                self.blocked("clock_wrong",Some((LATER,Retry::Consent)),now,&mut out),
            (State::Consent,Input::Consent(Consent::Unusable))=>{
                self.state=State::Done;self.emit(Line::Result("uncertain"),&mut out);Act::Exit
            }
            (State::Record,Input::Record(RecordState::Usable))=>{self.state=State::Reporting;Act::Report}
            (State::Record,Input::Record(RecordState::Remeasure))=>{self.state=State::Measuring;Act::Measure}
            (State::Measuring,Input::Measuring(n))=>{self.emit(Line::Measuring(n),&mut out);Act::None}
            (State::Measuring,Input::Measured("measured_pass"))=>{self.state=State::Reporting;Act::Report}
            (State::Measuring,Input::Measured(code))=>{
                let retry=(code=="computer_too_busy_to_measure").then_some((600_000,Retry::Measure));
                self.blocked(code,retry,now,&mut out)
            }
            (State::Reporting,Input::Reported(ReportEnd::Taken))=>{self.state=State::Checking;Act::CheckPermission}
            (State::Reporting,Input::Reported(ReportEnd::Refused))=>self.blocked("hub_report_refused",Some((LATER,Retry::Report)),now,&mut out),
            (State::Reporting,Input::Reported(ReportEnd::Removed))=>self.blocked(REMOVED,Some((LATER,Retry::Report)),now,&mut out),
            (State::Reporting,Input::Reported(ReportEnd::Unreachable))=>self.blocked("hub_unreachable",Some((LATER,Retry::Report)),now,&mut out),
            (State::Checking,Input::Permission(Permission::Allowed))=>{
                self.gave_way=false;self.opened=now;self.worked=false;self.state=State::Ready;self.emit(Line::Ready,&mut out);Act::Stream
            }
            (State::Checking,Input::Permission(Permission::Blocked(code)))=>{
                let retry=(code.starts_with("hub_")||code=="clock_wrong").then_some((LATER,Retry::Check));
                self.blocked(code,retry,now,&mut out)
            }
            (State::Checking,Input::Permission(Permission::Slower))|(State::Ready|State::Working,Input::StreamEnded(StreamEnd::Slower)) if !self.gave_way=>{
                self.slower=self.slower.saturating_add(1);
                // Five times in a row is more than one busy minute: then a person is told that nothing goes on.
                if self.slower>=5{self.blocked("hub_unreachable",Some((LATER,Retry::Check)),now,&mut out)}
                else{let at=now.saturating_add(next_look::until_next_look(&self.node,now,0));self.state=State::Checking;self.retry=Some((at,Retry::Check));Act::Wait(Some(at))}
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Slower))=>{self.state=State::WaitingIdle;Act::WaitOwnerIdle}
            (State::Checking,Input::Permission(Permission::HubUnreachable))=>{
                self.blocked("hub_unreachable",Some((LATER,Retry::Check)),now,&mut out)
            }
            (State::Checking,Input::Permission(Permission::OnBattery))=>self.blocked("on_battery",Some((POWER_MS,Retry::Check)),now,&mut out),
            (State::Checking,Input::Permission(Permission::ConsentGone))=>self.blocked("no_permission",None,now,&mut out),
            (State::Checking,Input::Permission(Permission::AllowanceUsed{retry_at_ms}))=>
                self.blocked("allowance_used",Some((self.next_day(retry_at_ms,now),Retry::Check)),now,&mut out),
            (State::Checking,Input::Permission(Permission::LastJobOpen{retry_at_ms}))=>
                self.blocked("recovery_required",Some((retry_at_ms.saturating_sub(now).max(1_000),Retry::Check)),now,&mut out),
            (State::Ready|State::Working,Input::Unit(UnitEvent::Working))=>{
                self.strikes=0;self.slower=0;self.empty=0;self.busy=0;self.worked=true;self.state=State::Working;self.emit(Line::Working,&mut out);Act::None
            }
            (State::Ready|State::Working,Input::Unit(UnitEvent::GaveWay))=>{
                self.strikes=0;self.worked=true;self.gave_way=true;self.emit(Line::GaveWay,&mut out);Act::None
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Ended))=>{
                self.strikes=0;self.slower=0;self.unsettled=0;
                // While a line is open the Hub calls through it when there is work.
                let lived=now>=self.opened.saturating_add(SESSION_MIN_MS);if lived{self.empty=0;}
                if self.gave_way{self.state=State::WaitingIdle;Act::WaitOwnerIdle}
                else if self.worked{self.state=State::Checking;Act::CheckPermission}
                // After a line that lived, soon, but never all at the same second: a new Hub ends every line at once.
                else{let at=now.saturating_add(if lived{next_look::own_moment(&self.node,now,30_000).max(1)}else{self.later("",now)});self.state=State::Checking;self.retry=Some((at,Retry::Check));Act::Wait(Some(at))}
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::OwnerActive))=>{
                // Work is there: this computer is watched, the Hub is not asked, until the person is away.
                self.busy=self.busy.saturating_add(1);self.strikes=0;self.empty=0;
                self.emit(Line::GaveWay,&mut out);self.state=State::WaitingIdle;Act::WaitOwnerIdle
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Changed))=>{self.state=State::Checking;Act::CheckPermission}
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Failed))=>{
                if self.gave_way{self.state=State::WaitingIdle;Act::WaitOwnerIdle}
                else{
                    self.strikes=self.strikes.saturating_add(1);
                    if self.strikes>=2{self.blocked("hub_unreachable",Some((LATER,Retry::Check)),now,&mut out)}
                    else{self.state=State::Checking;Act::CheckPermission}
                }
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Unsettled))=>{
                if self.gave_way{self.state=State::WaitingIdle;Act::WaitOwnerIdle}
                else{
                    self.unsettled=self.unsettled.saturating_add(1);
                    if self.unsettled<UNSETTLED_MAX{self.blocked("recovery_required",Some((LATER,Retry::Check)),now,&mut out)}
                    else{self.state=State::Done;self.emit(Line::Result("uncertain"),&mut out);Act::Exit}
                }
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::AllowanceUsed{retry_at_ms}))=>{
                // The day is spent: say it once and ask again at the next UTC
                // day without any request from the owner.
                self.strikes=0;
                self.blocked("allowance_used",Some((self.next_day(retry_at_ms,now),Retry::Check)),now,&mut out)
            }
            (State::WaitingIdle,Input::OwnerIdle)=>{
                self.gave_way=false;self.state=State::Checking;
                if self.busy==0{Act::CheckPermission}
                // The look before a claim is stricter than this one: 5 s first, up to 5 min when they keep disagreeing.
                else{let at=now.saturating_add((5_000u64<<(self.busy-1).min(6)).min(300_000));self.retry=Some((at,Retry::Check));Act::Wait(Some(at))}
            }
            _=>Act::None,
        };
        (out,act)
    }
    /// The clock reached the retry time (or not): what to do now.
    pub fn wake(&mut self,now:u64)->Act{
        match self.retry{
            Some((at,what)) if now>=at=>{
                self.retry=None;
                match what{
                    Retry::Consent=>{self.state=State::Consent;Act::Consent}
                    Retry::Measure=>{self.state=State::Measuring;Act::Measure}
                    Retry::Report=>{self.state=State::Reporting;Act::Report}
                    Retry::Check=>{self.state=State::Checking;Act::CheckPermission}
                }
            }
            Some((at,_))=>Act::Wait(Some(at)),
            None=>Act::Wait(None),
        }
    }
}

/// The calls the host makes. The Windows binary implements them with
/// `WindowsHost`; the tests with a script.
pub trait Host{
    fn consent(&mut self)->Consent;
    fn record(&mut self)->RecordState;
    /// The measurement; `progress` is told 1..=5 for the run that starts now.
    fn measure(&mut self,progress:&mut dyn FnMut(u8))->&'static str;
    fn report(&mut self)->ReportEnd;
    fn permission(&mut self)->Permission;
    fn stream(&mut self,unit:&mut dyn FnMut(UnitEvent))->StreamEnd;
    /// Wait until the owner's computer is idle again; false when stopped.
    fn wait_owner_idle(&mut self)->bool;
    fn sleep(&mut self,ms:u64);
    /// A name of this computer that stays; only the moment of its next look comes from it.
    fn name(&self)->String;
    fn stopped(&self)->bool;
}
/// How long one `Wait` sleeps before the stop flag is looked at again.
pub const WAIT_SLICE_MS:u64=100;

/// Drives the machine with the host's calls until it ends. Returns the
/// RESULT code it printed.
pub fn drive<H:Host>(host:&mut H,clock:impl Fn()->u64,print:&mut impl FnMut(&str))->Option<&'static str>{
    let mut machine=Machine::new(&host.name());
    let mut act=machine.start();
    loop{
        if host.stopped(){
            let (lines,next)=machine.step(Input::Stopped,clock());
            for line in lines{print(&line.text());}
            if next==Act::Exit{return machine.result();}
        }
        act=match act{
            Act::Consent=>{let ok=host.consent();advance(&mut machine,Input::Consent(ok),&clock,&mut *print)}
            Act::Record=>{let r=host.record();advance(&mut machine,Input::Record(r),&clock,&mut *print)}
            Act::Measure=>{
                let code=host.measure(&mut |n|{
                    let (lines,_)=machine.step(Input::Measuring(n),clock());
                    for line in lines{print(&line.text());}
                });
                if host.stopped(){continue;}
                advance(&mut machine,Input::Measured(code),&clock,&mut *print)
            }
            Act::Report=>{let ok=host.report();advance(&mut machine,Input::Reported(ok),&clock,&mut *print)}
            Act::CheckPermission=>{let p=host.permission();advance(&mut machine,Input::Permission(p),&clock,&mut *print)}
            Act::Stream=>{
                let end=host.stream(&mut |u|{
                    let (lines,_)=machine.step(Input::Unit(u),clock());
                    for line in lines{print(&line.text());}
                });
                advance(&mut machine,Input::StreamEnded(end),&clock,&mut *print)
            }
            Act::WaitOwnerIdle=>{
                if host.wait_owner_idle(){advance(&mut machine,Input::OwnerIdle,&clock,&mut *print)}
                else{continue;}
            }
            Act::Wait(at)=>{
                let now=clock();
                let ms=at.map_or(WAIT_SLICE_MS,|t|t.saturating_sub(now).min(WAIT_SLICE_MS)).max(1);
                host.sleep(ms);
                if at.is_some_and(|t|clock()>=t){machine.wake(clock())}else{act}
            }
            Act::Exit=>return machine.result(),
            Act::None=>machine.wake(clock()),
        };
    }
}
fn advance(machine:&mut Machine,input:Input,clock:&impl Fn()->u64,print:&mut impl FnMut(&str))->Act{
    let (lines,act)=machine.step(input,clock());
    for line in lines{print(&line.text());}
    act
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    const NODE:&str="nod_test";
    /// When the look after `empty` empty ones comes, begun at `now`.
    fn look(now:u64,empty:u32)->u64{now+next_look::until_next_look(NODE,now,empty)}
    /// Calls with scripted answers and a clock the sleeps move.
    struct Fake{
        clock:Rc<Cell<u64>>,
        calls:Vec<&'static str>,
        consent:Consent,
        record:RecordState,
        runs:VecDeque<u8>,
        measure_code:&'static str,
        report:bool,
        permission:VecDeque<Permission>,
        units:VecDeque<UnitEvent>,
        stream_end:VecDeque<StreamEnd>,
        owner_idle:bool,
        stopped:bool,
        /// The shell closes stdin after this many sessions (0 = never).
        stop_after_streams:usize,
    }
    impl Fake{
        fn new()->Self{Self{clock:Rc::new(Cell::new(0)),calls:Vec::new(),consent:Consent::Given,record:RecordState::Usable,
            runs:VecDeque::new(),measure_code:"measured_pass",report:true,permission:VecDeque::new(),
            units:VecDeque::new(),stream_end:VecDeque::new(),owner_idle:true,stopped:false,
            stop_after_streams:0}}
        fn clock(&self)->Rc<Cell<u64>>{self.clock.clone()}
        fn count(&self,name:&str)->usize{self.calls.iter().filter(|c|**c==name).count()}
    }
    impl Host for Fake{
        fn consent(&mut self)->Consent{self.calls.push("consent");self.consent}
        fn record(&mut self)->RecordState{self.calls.push("record");self.record}
        fn measure(&mut self,progress:&mut dyn FnMut(u8))->&'static str{
            self.calls.push("measure");
            while let Some(n)=self.runs.pop_front(){progress(n);}
            self.measure_code
        }
        fn report(&mut self)->ReportEnd{self.calls.push("report");if self.report{ReportEnd::Taken}else{ReportEnd::Unreachable}}
        fn permission(&mut self)->Permission{
            self.calls.push("permission");
            self.permission.pop_front().unwrap_or(Permission::Allowed)
        }
        fn stream(&mut self,unit:&mut dyn FnMut(UnitEvent))->StreamEnd{
            self.calls.push("stream");
            while let Some(u)=self.units.pop_front(){unit(u);}
            let end=self.stream_end.pop_front().unwrap_or(StreamEnd::Ended);
            let opened=self.calls.iter().filter(|c|**c=="stream").count();
            if self.stop_after_streams>0&&opened>=self.stop_after_streams{self.stopped=true;}
            end
        }
        fn wait_owner_idle(&mut self)->bool{self.calls.push("idle");self.owner_idle}
        fn sleep(&mut self,ms:u64){self.clock.set(self.clock.get()+ms);}
        fn stopped(&self)->bool{self.stopped}
        fn name(&self)->String{NODE.into()}
    }
    fn drive_fake(fake:&mut Fake)->(Vec<String>,Option<&'static str>){
        let clock=fake.clock();
        let mut lines=Vec::new();
        let result=drive(fake,||clock.get(),&mut |line|lines.push(line.to_owned()));
        (lines,result)
    }

    #[test]
    fn a_refused_report_is_not_called_an_unreachable_hub(){
        let to=|end|{let mut m=Machine::new(NODE);
            for input in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable)]{let _=m.step(input,0);}
            m.step(Input::Reported(end),5)};
        assert_eq!(to(ReportEnd::Refused),(vec![Line::NotAccepting("hub_report_refused")],Act::Wait(Some(look(5,0)))));
        assert_eq!(to(ReportEnd::Unreachable),(vec![Line::NotAccepting("hub_unreachable")],Act::Wait(Some(look(5,0)))));
    }
    #[test]fn a_wrong_clock_is_named_and_asked_again_by_itself(){
        let mut m=Machine::new(NODE);
        assert_eq!(m.step(Input::Consent(Consent::ClockWrong),5),(vec![Line::NotAccepting("clock_wrong")],Act::Wait(Some(look(5,0)))));
        assert_eq!(m.wake(look(5,0)),Act::Consent);
        for i in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken)]{let _=m.step(i,60_005);}
        assert_eq!(m.step(Input::Permission(Permission::Blocked("clock_wrong")),170_000).1,Act::Wait(Some(look(170_000,0))),"a clock is set by a person: no longer wait");
        assert_eq!(m.wake(look(170_000,0)),Act::CheckPermission);
    }
    #[test]fn the_order_is_consent_record_measure_report_permission_then_work(){
        let mut f=Fake::new();f.record=RecordState::Remeasure;
        f.runs=VecDeque::from([1,2]);
        f.units=VecDeque::from([UnitEvent::Working]);
        f.stop_after_streams=1;
        let (lines,result)=drive_fake(&mut f);
        assert_eq!(lines,["STATE measuring 1","STATE measuring 2","STATE ready","STATE working","RESULT stopped"]);
        assert_eq!(result,Some("stopped"));
        assert_eq!(f.calls,["consent","record","measure","report","permission","stream"]);
    }
    #[test]fn a_usable_record_is_not_measured_again(){
        let mut f=Fake::new();f.stop_after_streams=1;
        let (lines,result)=drive_fake(&mut f);
        assert_eq!(lines,["STATE ready","RESULT stopped"]);
        assert_eq!(result,Some("stopped"));
        assert_eq!(f.count("measure"),0);
        assert_eq!(f.calls,["consent","record","report","permission","stream"]);
    }
    #[test]fn gave_way_in_the_driver_waits_for_idle_before_the_next_session(){
        let mut f=Fake::new();
        f.units=VecDeque::from([UnitEvent::Working,UnitEvent::GaveWay]);
        f.stream_end=VecDeque::from([StreamEnd::Unsettled,StreamEnd::Ended]);
        f.owner_idle=true;
        f.stop_after_streams=2;
        let (lines,result)=drive_fake(&mut f);
        assert_eq!(lines,["STATE ready","STATE working","STATE gave_way","STATE ready","RESULT stopped"]);
        assert_eq!(f.count("idle"),1);
        assert_eq!(f.count("stream"),2);
        assert_eq!(result,Some("stopped"));
    }
    #[test]fn no_line_is_printed_twice_while_nothing_changes(){
        let mut m=Machine::new(NODE);
        let mut out=Vec::new();
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Remeasure),0);
        for n in [2,2,3,3,3]{let (l,a)=m.step(Input::Measuring(n),0);out.extend(l);assert_eq!(a,Act::None);}
        for input in [Input::Measured("measured_pass"),Input::Reported(ReportEnd::Taken)]{
            let (l,_)=m.step(input,0);out.extend(l);
        }
        for _ in 0..2{let (l,_)=m.step(Input::Permission(Permission::Allowed),0);out.extend(l);}
        assert_eq!(out,[Line::Measuring(2),Line::Measuring(3),Line::Ready]);
    }
    #[test]fn stop_wins_in_every_state(){
        // (inputs that reach the state, the state)
        let paths:Vec<(Vec<Input>,State)>=vec![
            (vec![],State::Consent),
            (vec![Input::Consent(Consent::Given)],State::Record),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Remeasure)],State::Measuring),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Usable)],State::Reporting),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken)],State::Checking),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),Input::Permission(Permission::Allowed)],State::Ready),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),Input::Permission(Permission::Allowed),Input::Unit(UnitEvent::Working)],State::Working),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),Input::Permission(Permission::Allowed),Input::Unit(UnitEvent::GaveWay),Input::StreamEnded(StreamEnd::Unsettled)],State::WaitingIdle),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),Input::Permission(Permission::HubUnreachable)],State::NotAccepting),
            (vec![Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),Input::Permission(Permission::Allowed),Input::StreamEnded(StreamEnd::Unsettled)],State::NotAccepting),
        ];
        for (path,state) in paths{
            let mut m=Machine::new(NODE);
            for input in path{let _=m.step(input,0);}
            assert_eq!(m.state,state);
            let (lines,act)=m.step(Input::Stopped,0);
            if state==State::Done{
                // Already ended: Stop adds nothing and prints no second RESULT.
                assert_eq!((lines,act),(vec![],Act::Exit),"{state:?}");
                assert_eq!(m.result(),Some("uncertain"),"{state:?}");
            }else{
                assert_eq!(lines,vec![Line::Result("stopped")],"{state:?}");
                assert_eq!(act,Act::Exit,"{state:?}");
                assert_eq!(m.result(),Some("stopped"),"{state:?}");
                // A second Stop prints nothing and still ends.
                assert_eq!(m.step(Input::Stopped,0),(vec![],Act::Exit),"{state:?}");
            }
        }
    }
    #[test]fn nothing_claims_a_unit_outside_ready(){
        let blocked=||{
            let mut m=Machine::new(NODE);
            let _=m.step(Input::Consent(Consent::Given),0);
            let _=m.step(Input::Record(RecordState::Usable),0);
            let _=m.step(Input::Reported(ReportEnd::Taken),0);
            m
        };
        let codes=[
            (Permission::Blocked("hub_build_stopped"),Some(look(1_000,0)-1_000)),
            (Permission::Blocked("qualification_expired"),None),
            (Permission::HubUnreachable,Some(look(1_000,0)-1_000)),
            (Permission::OnBattery,Some(10_000)),
            (Permission::ConsentGone,None),
            (Permission::AllowanceUsed{retry_at_ms:61_000},Some(60_000+next_look::own_moment(NODE,61_000,60_000))),
            (Permission::LastJobOpen{retry_at_ms:61_000},Some(60_000)),
        ];
        for (answer,retry) in codes{
            let mut m=blocked();
            let (lines,act)=m.step(Input::Permission(answer),1_000);
            assert!(matches!(lines.as_slice(),[Line::NotAccepting(_)]),"{answer:?}");
            assert_eq!(act,Act::Wait(retry.map(|ms|1_000+ms)),"{answer:?}");
            assert!(!m.may_claim(),"{answer:?}");
            for input in [Input::Unit(UnitEvent::Working),Input::Unit(UnitEvent::GaveWay),
                Input::StreamEnded(StreamEnd::Ended),Input::Permission(Permission::Allowed),
                Input::Measured("measured_pass"),Input::Reported(ReportEnd::Taken)]{
                assert_ne!(m.step(input,1_000).1,Act::Stream,"{answer:?} {input:?}");
            }
            // A retry moves to its call, never to the stream.
            assert_ne!(m.wake(retry.map_or(1_000,|ms|1_000+ms)),Act::Stream,"{answer:?}");
        }
    }
    #[test]fn hub_codes_are_asked_again_ever_more_seldom_and_a_busy_measure_after_10_min(){
        let mut m=Machine::new(NODE);
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        assert_eq!(m.step(Input::Permission(Permission::HubUnreachable),10).1,Act::Wait(Some(look(10,0))));
        assert_eq!(m.wake(59_999),Act::Wait(Some(look(10,0))));
        assert_eq!(m.wake(look(10,0)),Act::CheckPermission);
        for (n,code) in ["hub_build_unknown","hub_owner_paused","hub_build_unknown","hub_build_unknown","hub_build_unknown"].into_iter().enumerate(){
            let now=1_000_000*(n as u64+1);
            assert_eq!(m.step(Input::Permission(Permission::Blocked(code)),now).1,Act::Wait(Some(look(now,n as u32+1))),"{code} {n}");
            assert!(look(now,n as u32+1)-now<next_look::LONGEST_MS);
            assert_eq!(m.wake(look(now,n as u32+1)),Act::CheckPermission);
        }
        // Work begins the count again; a Hub that lets the computer in and drops it at once does not.
        let _=m.step(Input::Permission(Permission::Allowed),9_000_000);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),9_000_001),(vec![],Act::Wait(Some(look(9_000_001,6)))));
        let _=m.wake(look(9_000_001,6));let _=m.step(Input::Permission(Permission::Allowed),11_000_000);let _=m.step(Input::Unit(UnitEvent::Working),11_000_001);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),11_000_002).1,Act::CheckPermission);
        assert_eq!(m.step(Input::Permission(Permission::HubUnreachable),11_000_003).1,Act::Wait(Some(look(11_000_003,0))));
        let mut m=Machine::new(NODE);
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Remeasure),0);
        assert_eq!(m.step(Input::Measured("computer_too_busy_to_measure"),0).1,Act::Wait(Some(600_000)));
        assert_eq!(m.wake(600_000),Act::Measure);
        // A code with no named retry waits for the owner.
        let mut m=Machine::new(NODE);
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Remeasure),0);
        assert_eq!(m.step(Input::Measured("measurement_failed"),0).1,Act::Wait(None));
    }
    #[test]fn gave_way_waits_for_the_owner_and_then_takes_work_again(){
        let mut m=Machine::new(NODE);
        let mut out=Vec::new();
        for input in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),
            Input::Permission(Permission::Allowed),Input::Unit(UnitEvent::Working),Input::Unit(UnitEvent::GaveWay)]{
            out.extend(m.step(input,0).0);
        }
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Unsettled),0),(vec![],Act::WaitOwnerIdle));
        assert_eq!(m.step(Input::OwnerIdle,0),(vec![],Act::CheckPermission));
        out.extend(m.step(Input::Permission(Permission::Allowed),0).0);
        assert_eq!(out,[Line::Ready,Line::Working,Line::GaveWay,Line::Ready]);
    }
    #[test]fn an_unsettled_session_settles_twice_by_itself_then_needs_a_person(){
        let mut m=Machine::new(NODE);
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        for n in 1..=2u64{
            let _=m.step(Input::Permission(Permission::Allowed),n);
            assert_eq!(m.step(Input::StreamEnded(StreamEnd::Unsettled),n),
                (vec![Line::NotAccepting("recovery_required")],Act::Wait(Some(look(n,0)))));
            assert_eq!(m.wake(look(n,0)),Act::CheckPermission);
        }
        let _=m.step(Input::Permission(Permission::Allowed),3);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Unsettled),3),
            (vec![Line::Result("uncertain")],Act::Exit));
    }
    #[test]fn a_failed_session_is_tried_once_more_then_waits(){
        let mut m=Machine::new(NODE);
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        let _=m.step(Input::Permission(Permission::Allowed),0);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Failed),0).1,Act::CheckPermission);
        let _=m.step(Input::Permission(Permission::Allowed),0);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Failed),0).1,Act::Wait(Some(look(0,0))));
    }
    fn ready(at:u64)->Machine{
        let mut m=Machine::new(NODE);
        for input in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),
            Input::Permission(Permission::Allowed)]{let _=m.step(input,at);}
        m
    }
    #[test]fn a_session_that_ends_at_once_without_work_is_not_opened_again_at_once(){
        let mut m=ready(1_000);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),1_005),(vec![],Act::Wait(Some(look(1_005,0)))));
        assert_eq!(m.wake(look(1_005,0)-1),Act::Wait(Some(look(1_005,0))));
        assert_eq!(m.wake(look(1_005,0)),Act::CheckPermission);
        let mut m=ready(1_000);let _=m.step(Input::Unit(UnitEvent::Working),1_001);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),1_005).1,Act::CheckPermission);
        let mut m=ready(1_000);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),61_000).1,Act::Wait(Some(61_000+next_look::own_moment(NODE,61_000,30_000).max(1))),"one that lived goes on soon");
    }
    #[test]fn after_giving_way_the_owner_comes_first_however_the_session_ends(){
        for end in [StreamEnd::Ended,StreamEnd::Failed,StreamEnd::Unsettled]{
            let mut m=ready(0);let _=m.step(Input::Unit(UnitEvent::GaveWay),1);
            assert_eq!(m.step(Input::StreamEnded(end),2).1,Act::WaitOwnerIdle,"{end:?}");
        }
    }
    /// Seen on a PC (12-23): "Cannot reach AEGIS Hub" stood between two "ready", because an agent with many old calls asked more than
    /// 120 questions in a minute.
    #[test]fn too_many_questions_are_no_news_until_the_fifth_time(){
        assert_eq!(failed("events.next hub 429 RATE_LIMITED"),StreamEnd::Slower);assert_eq!(unsettled("contract.get hub 429 RATE_LIMITED"),StreamEnd::Slower);
        assert_eq!(failed("events.next hub 503"),StreamEnd::Failed);assert_eq!(failed(""),StreamEnd::Failed);
        let mut m=ready(0);let mut at=0;
        for n in 1..=4{
            let (lines,act)=m.step(Input::StreamEnded(StreamEnd::Slower),at);assert_eq!(lines,vec![],"{n}");assert!(!m.may_claim());
            assert_eq!(act,Act::Wait(Some(look(at,0))));at=look(at,0);assert_eq!(m.wake(at),Act::CheckPermission);
            assert_eq!(m.step(Input::Permission(Permission::Allowed),at),(vec![],Act::Stream),"the word ready stands already");
        }
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Slower),at).0,vec![Line::NotAccepting("hub_unreachable")]);
        // A line that lived makes them one busy minute again; a permission that was not read is the same.
        let mut m=ready(0);let _=m.step(Input::StreamEnded(StreamEnd::Slower),1);at=look(1,0);let _=m.wake(at);
        assert_eq!(m.step(Input::Permission(Permission::Slower),at).0,vec![]);assert_eq!(m.slower,2);
        at=look(at,0);let _=m.wake(at);let _=m.step(Input::Permission(Permission::Allowed),at);let _=m.step(Input::StreamEnded(StreamEnd::Ended),at+1);assert_eq!(m.slower,0);
        // The person comes first here too.
        let mut m=ready(0);let _=m.step(Input::Unit(UnitEvent::GaveWay),1);assert_eq!(m.step(Input::StreamEnded(StreamEnd::Slower),2).1,Act::WaitOwnerIdle);
    }
    #[test]fn a_used_up_day_is_said_and_asked_again_at_the_next_one(){
        let mut m=ready(0);
        let retry=86_400_000u64;let own=retry+next_look::own_moment(NODE,retry,60_000);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::AllowanceUsed{retry_at_ms:retry}),10),
            (vec![Line::NotAccepting("allowance_used")],Act::Wait(Some(own))));
        assert!(!m.may_claim());
        for input in [Input::Permission(Permission::Allowed),Input::Unit(UnitEvent::Working)]{
            assert_ne!(m.step(input,11).1,Act::Stream);
        }
        assert_eq!(m.wake(own-1),Act::Wait(Some(own)));
        assert_eq!(m.wake(own),Act::CheckPermission);
    }
    #[test]fn a_used_up_day_at_permission_also_waits_for_the_next_one(){
        let mut m=Machine::new(NODE);
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        let retry=86_400_000u64;let own=retry+next_look::own_moment(NODE,retry,60_000);
        assert_eq!(m.step(Input::Permission(Permission::AllowanceUsed{retry_at_ms:retry}),10),
            (vec![Line::NotAccepting("allowance_used")],Act::Wait(Some(own))));
        assert_eq!(m.wake(own),Act::CheckPermission);
    }
    #[test]fn a_silent_hub_at_start_is_not_a_refusal(){
        let mut m=Machine::new(NODE);
        assert_eq!(m.step(Input::Consent(Consent::HubUnreachable),5),
            (vec![Line::NotAccepting("hub_unreachable")],Act::Wait(Some(look(5,0)))));
        assert_eq!(m.wake(look(5,0)),Act::Consent);
        assert_eq!(m.step(Input::Consent(Consent::Given),look(5,0)+1).1,Act::Record);
        let mut m=Machine::new(NODE);
        assert_eq!(m.step(Input::Consent(Consent::Unusable),0),(vec![Line::Result("uncertain")],Act::Exit));
    }
    #[test]fn plugging_in_goes_on_by_itself(){
        let mut m=Machine::new(NODE);
        for input in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken)]{let _=m.step(input,0);}
        assert_eq!(m.step(Input::Permission(Permission::OnBattery),0).1,Act::Wait(Some(10_000)));
        assert_eq!(m.wake(10_000),Act::CheckPermission);
        assert_eq!(m.step(Input::Permission(Permission::OnBattery),10_000).0,vec![]);
        let _=m.wake(20_000);
        assert_eq!(m.step(Input::Permission(Permission::Allowed),20_000),(vec![Line::Ready],Act::Stream));
    }
    #[test]
    fn a_computer_removed_on_the_hub_is_told_so_and_only_a_401_says_it(){
        for stage in ["identity.node.status hub 401 UNAUTHENTICATED_CLAIM","identity.node.capacity.report hub 401 UNAUTHENTICATED_CLAIM"]{assert!(says_removed(stage),"{stage}");}
        for stage in ["","agent.settings.get hub 401 UNAUTHENTICATED_CLAIM","lease.claim hub 401 UNAUTHENTICATED_CLAIM","hub 401 UNAUTHENTICATED_CLAIM","identity.node.status hub 401",
            "identity.node.status hub 403 CAPABILITY_DENIED","identity.node.status hub 503","report","consent","winhttp 401","clock"]{assert!(!says_removed(stage),"{stage}");}
        for (stage,no) in [("identity.node.capacity.report hub 409 CONFLICT",true),("identity.node.capacity.report hub 400",true),("identity.node.capacity.report hub 429 RATE_LIMITED",false),
            ("identity.node.capacity.report hub 503",false),("report",false),("",false),("winhttp 4xx",false)]{assert_eq!(says_no(stage),no,"{stage}");}
        for (stage,answer) in [("identity.node.status hub 401 UNAUTHENTICATED_CLAIM",Permission::Blocked(REMOVED)),("identity.node.status hub 403 CAPABILITY_DENIED",Permission::Blocked("hub_refused")),
            ("agent.settings.get hub 401 UNAUTHENTICATED_CLAIM",Permission::Blocked("hub_refused")),("identity.node.status hub 503",Permission::HubUnreachable),("identity.node.status hub 429",Permission::Slower),
            ("permission",Permission::HubUnreachable)]{
            assert_eq!(unanswered(stage),answer,"{stage}");
            assert_eq!(no_consent(stage),match answer{Permission::Blocked(REMOVED)=>Consent::Removed,Permission::Blocked(_)=>Consent::Refused,_=>Consent::HubUnreachable},"{stage}");
        }
        let mut m=Machine::new(NODE);
        assert_eq!(m.step(Input::Consent(Consent::Refused),5),(vec![Line::NotAccepting("hub_refused")],Act::Wait(Some(look(5,0)))));
        assert_eq!(m.wake(look(5,0)),Act::Consent);
        let mut m=Machine::new(NODE);
        assert_eq!(m.step(Input::Consent(Consent::Removed),5),(vec![Line::NotAccepting("hub_device_removed")],Act::Wait(Some(look(5,0)))));
        assert_eq!(m.wake(look(5,0)),Act::Consent);
        let mut m=Machine::new(NODE);m.step(Input::Consent(Consent::Given),0);m.step(Input::Record(RecordState::Usable),0);
        assert_eq!(m.step(Input::Reported(ReportEnd::Removed),5),(vec![Line::NotAccepting("hub_device_removed")],Act::Wait(Some(look(5,0)))));
        assert_eq!(m.wake(look(5,0)),Act::Report);
        m.step(Input::Reported(ReportEnd::Taken),look(5,0)+1);
        assert_eq!(m.step(Input::Permission(Permission::Blocked(REMOVED)),look(5,0)+2),(vec![],Act::Wait(Some(look(look(5,0)+2,1)))));
        assert!(!m.may_claim(),"the line stands already, so it is not printed twice");
    }
    #[test]fn a_job_that_finds_the_person_at_the_computer_is_no_unfinished_job(){
        for (stage,end) in [("turn.idle_sample",StreamEnd::OwnerActive),("turn.power",StreamEnd::Changed),("hub_owner_paused",StreamEnd::Changed),
            ("turn.not_begun turn.hold",StreamEnd::OwnerActive),("turn.not_begun turn.idle_sample",StreamEnd::OwnerActive),("turn.not_begun safe.status_too_old",StreamEnd::OwnerActive),
            ("turn.not_begun safe.power",StreamEnd::Changed),("turn.not_begun safe.consent",StreamEnd::Changed),("turn.not_begun qualification_expired",StreamEnd::Changed),("turn.not_begun hub_build_stopped",StreamEnd::Changed),
            ("turn.not_begun turn.begin",StreamEnd::OwnerActive),("turn.not_begun unit_below_measured_minimum",StreamEnd::OwnerActive),("turn.mark",StreamEnd::Unsettled),("safe.power",StreamEnd::Unsettled),
            ("turn.idle_sample_2",StreamEnd::Unsettled),("turn.hold",StreamEnd::Unsettled),("turn.claim",StreamEnd::Unsettled),("",StreamEnd::Unsettled)]{
            assert_eq!(unsettled(stage),end,"{stage}");
        }
        let mut m=ready(0);
        for (n,wait) in [5_000u64,10_000,20_000,40_000,80_000,160_000,300_000,300_000,300_000].into_iter().enumerate(){ // however often, it never ends the host
            let now=1_000_000*(n as u64+1);
            assert_eq!(m.step(Input::StreamEnded(StreamEnd::OwnerActive),now),(vec![Line::GaveWay],Act::WaitOwnerIdle));
            assert_eq!(m.step(Input::OwnerIdle,now+7),(vec![],Act::Wait(Some(now+7+wait))));
            assert_eq!(m.wake(now+7+wait),Act::CheckPermission);
            assert_eq!(m.step(Input::Permission(Permission::Allowed),now+7+wait),(vec![Line::Ready],Act::Stream));
        }
        // Refusals before it do not lengthen it, and a job that ran begins the count again.
        let mut m=ready(0);let _=m.step(Input::Unit(UnitEvent::Working),1);let _=m.step(Input::StreamEnded(StreamEnd::Ended),2);
        for t in [1_000_000u64,3_000_000,6_000_000]{let _=m.step(Input::Permission(Permission::Blocked("hub_build_stopped")),t);let _=m.wake(t+900_000);}
        let _=m.step(Input::Permission(Permission::Allowed),9_000_000);let _=m.step(Input::StreamEnded(StreamEnd::OwnerActive),9_000_001);
        assert_eq!(m.step(Input::OwnerIdle,9_000_002).1,Act::Wait(Some(9_005_002)));
        let _=m.wake(9_005_002);let _=m.step(Input::Permission(Permission::Allowed),9_005_002);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Changed),9_100_000),(vec![],Act::CheckPermission));
        assert_eq!(m.step(Input::Permission(Permission::OnBattery),9_100_001).0,vec![Line::NotAccepting("on_battery")]);
    }
    #[test]fn line_text_is_the_contract_wording(){
        assert_eq!(Line::Measuring(3).text(),"STATE measuring 3");
        assert_eq!(Line::Ready.text(),"STATE ready");
        assert_eq!(Line::Working.text(),"STATE working");
        assert_eq!(Line::GaveWay.text(),"STATE gave_way");
        assert_eq!(Line::NotAccepting("hub_unreachable").text(),"STATE not_accepting hub_unreachable");
        assert_eq!(Line::Result("stopped").text(),"RESULT stopped");
    }
}
