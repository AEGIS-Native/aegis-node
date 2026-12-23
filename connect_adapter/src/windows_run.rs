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
    /// The day's CPU is used up; the host asks again at this UTC time.
    AllowanceUsed{retry_at_ms:u64},
    /// The end of the last job is not known yet; the host looks again then.
    LastJobOpen{retry_at_ms:u64}}
/// Did the agreement of this Start become a usable consent? The owner said yes
/// in the shell already, so a Hub that does not answer is never "refused".
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Consent{Given,HubUnreachable,Unusable,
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
    /// Ok: the stream ended or the cursor moved without an unresolved event.
    Ended,
    /// Ok(ReconcileRequired): an event or receipt needs a person first.
    Unsettled,
    /// Err: the session could not finish its read or its local checks.
    Failed,
    /// The day's CPU is used up: the host asks again at this UTC time.
    AllowanceUsed{retry_at_ms:u64},
}
/// What became of the report. A Hub that answered and refused is not a Hub
/// that cannot be reached, and the person is told which of the two it is.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ReportEnd{Taken,Refused,Unreachable}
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
    /// Turns in a row whose end is not known. Each start of a session first
    /// settles what its ledger can prove; only what stays open needs a person.
    unsettled:u8,
    /// When this session began and whether it brought a unit.
    opened:u64,
    worked:bool,
}
/// A session that ends early without work is not opened again before this.
const SESSION_MIN_MS:u64=10_000;
const UNSETTLED_MAX:u8=3;
/// Power is looked at on this computer only; no request leaves it on battery.
const POWER_MS:u64=10_000;
impl Machine{
    pub fn new()->Self{Self{state:State::Consent,last:None,retry:None,gave_way:false,strikes:0,unsettled:0,opened:0,worked:false}}
    pub fn start(&self)->Act{Act::Consent}
    /// True only where a unit may be claimed (`ready`) or is running.
    pub fn may_claim(&self)->bool{matches!(self.state,State::Ready|State::Working)}
    pub fn result(&self)->Option<&'static str>{match self.last{Some(Line::Result(code))=>Some(code),_=>None}}
    fn emit(&mut self,line:Line,out:&mut Vec<Line>){
        if self.last!=Some(line){self.last=Some(line);out.push(line);}
    }
    fn blocked(&mut self,code:&'static str,retry:Option<(u64,Retry)>,now:u64,out:&mut Vec<Line>)->Act{
        self.state=State::NotAccepting;
        self.retry=retry.map(|(after,what)|(now.saturating_add(after),what));
        self.emit(Line::NotAccepting(code),out);
        Act::Wait(self.retry.map(|(at,_)|at))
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
                self.blocked("hub_unreachable",Some((60_000,Retry::Consent)),now,&mut out),
            (State::Consent,Input::Consent(Consent::ClockWrong))=>
                self.blocked("clock_wrong",Some((60_000,Retry::Consent)),now,&mut out),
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
            (State::Reporting,Input::Reported(ReportEnd::Refused))=>self.blocked("hub_report_refused",Some((60_000,Retry::Report)),now,&mut out),
            (State::Reporting,Input::Reported(ReportEnd::Unreachable))=>self.blocked("hub_unreachable",Some((60_000,Retry::Report)),now,&mut out),
            (State::Checking,Input::Permission(Permission::Allowed))=>{
                self.gave_way=false;self.opened=now;self.worked=false;self.state=State::Ready;self.emit(Line::Ready,&mut out);Act::Stream
            }
            (State::Checking,Input::Permission(Permission::Blocked(code)))=>{
                let retry=(code.starts_with("hub_")||code=="clock_wrong").then_some((60_000,Retry::Check));
                self.blocked(code,retry,now,&mut out)
            }
            (State::Checking,Input::Permission(Permission::HubUnreachable))=>{
                self.blocked("hub_unreachable",Some((60_000,Retry::Check)),now,&mut out)
            }
            (State::Checking,Input::Permission(Permission::OnBattery))=>self.blocked("on_battery",Some((POWER_MS,Retry::Check)),now,&mut out),
            (State::Checking,Input::Permission(Permission::ConsentGone))=>self.blocked("no_permission",None,now,&mut out),
            (State::Checking,Input::Permission(Permission::AllowanceUsed{retry_at_ms}))=>
                self.blocked("allowance_used",Some((retry_at_ms.saturating_sub(now),Retry::Check)),now,&mut out),
            (State::Checking,Input::Permission(Permission::LastJobOpen{retry_at_ms}))=>
                self.blocked("recovery_required",Some((retry_at_ms.saturating_sub(now).max(1_000),Retry::Check)),now,&mut out),
            (State::Ready|State::Working,Input::Unit(UnitEvent::Working))=>{
                self.strikes=0;self.worked=true;self.state=State::Working;self.emit(Line::Working,&mut out);Act::None
            }
            (State::Ready|State::Working,Input::Unit(UnitEvent::GaveWay))=>{
                self.strikes=0;self.worked=true;self.gave_way=true;self.emit(Line::GaveWay,&mut out);Act::None
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Ended))=>{
                self.strikes=0;self.unsettled=0;
                let again=self.opened.saturating_add(SESSION_MIN_MS);
                if self.gave_way{self.state=State::WaitingIdle;Act::WaitOwnerIdle}
                else if self.worked||now>=again{self.state=State::Checking;Act::CheckPermission}
                else{self.state=State::Checking;self.retry=Some((again,Retry::Check));Act::Wait(Some(again))}
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Failed))=>{
                if self.gave_way{self.state=State::WaitingIdle;Act::WaitOwnerIdle}
                else{
                    self.strikes=self.strikes.saturating_add(1);
                    if self.strikes>=2{self.blocked("hub_unreachable",Some((60_000,Retry::Check)),now,&mut out)}
                    else{self.state=State::Checking;Act::CheckPermission}
                }
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::Unsettled))=>{
                if self.gave_way{self.state=State::WaitingIdle;Act::WaitOwnerIdle}
                else{
                    self.unsettled=self.unsettled.saturating_add(1);
                    if self.unsettled<UNSETTLED_MAX{self.blocked("recovery_required",Some((60_000,Retry::Check)),now,&mut out)}
                    else{self.state=State::Done;self.emit(Line::Result("uncertain"),&mut out);Act::Exit}
                }
            }
            (State::Ready|State::Working,Input::StreamEnded(StreamEnd::AllowanceUsed{retry_at_ms}))=>{
                // The day is spent: say it once and ask again at the next UTC
                // day without any request from the owner.
                self.strikes=0;
                self.blocked("allowance_used",Some((retry_at_ms.saturating_sub(now),Retry::Check)),now,&mut out)
            }
            (State::WaitingIdle,Input::OwnerIdle)=>{
                self.gave_way=false;self.state=State::Checking;Act::CheckPermission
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
    fn stopped(&self)->bool;
}
/// How long one `Wait` sleeps before the stop flag is looked at again.
pub const WAIT_SLICE_MS:u64=100;

/// Drives the machine with the host's calls until it ends. Returns the
/// RESULT code it printed.
pub fn drive<H:Host>(host:&mut H,clock:impl Fn()->u64,print:&mut impl FnMut(&str))->Option<&'static str>{
    let mut machine=Machine::new();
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
    }
    fn drive_fake(fake:&mut Fake)->(Vec<String>,Option<&'static str>){
        let clock=fake.clock();
        let mut lines=Vec::new();
        let result=drive(fake,||clock.get(),&mut |line|lines.push(line.to_owned()));
        (lines,result)
    }

    #[test]
    fn a_refused_report_is_not_called_an_unreachable_hub(){
        let to=|end|{let mut m=Machine::new();
            for input in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable)]{let _=m.step(input,0);}
            m.step(Input::Reported(end),5)};
        assert_eq!(to(ReportEnd::Refused),(vec![Line::NotAccepting("hub_report_refused")],Act::Wait(Some(60_005))));
        assert_eq!(to(ReportEnd::Unreachable),(vec![Line::NotAccepting("hub_unreachable")],Act::Wait(Some(60_005))));
    }
    #[test]fn a_wrong_clock_is_named_and_asked_again_by_itself(){
        let mut m=Machine::new();
        assert_eq!(m.step(Input::Consent(Consent::ClockWrong),5),(vec![Line::NotAccepting("clock_wrong")],Act::Wait(Some(60_005))));
        assert_eq!(m.wake(60_005),Act::Consent);
        for i in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken)]{let _=m.step(i,60_005);}
        assert_eq!(m.step(Input::Permission(Permission::Blocked("clock_wrong")),70_000).1,Act::Wait(Some(130_000)));
        assert_eq!(m.wake(130_000),Act::CheckPermission);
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
        let mut m=Machine::new();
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
            let mut m=Machine::new();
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
            let mut m=Machine::new();
            let _=m.step(Input::Consent(Consent::Given),0);
            let _=m.step(Input::Record(RecordState::Usable),0);
            let _=m.step(Input::Reported(ReportEnd::Taken),0);
            m
        };
        let codes=[
            (Permission::Blocked("hub_build_stopped"),Some(60_000u64)),
            (Permission::Blocked("qualification_expired"),None),
            (Permission::HubUnreachable,Some(60_000)),
            (Permission::OnBattery,Some(10_000)),
            (Permission::ConsentGone,None),
            (Permission::AllowanceUsed{retry_at_ms:61_000},Some(60_000)),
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
    #[test]fn hub_codes_are_asked_again_every_60_s_and_a_busy_measure_after_10_min(){
        let mut m=Machine::new();
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        assert_eq!(m.step(Input::Permission(Permission::HubUnreachable),10).1,Act::Wait(Some(60_010)));
        assert_eq!(m.wake(59_999),Act::Wait(Some(60_010)));
        assert_eq!(m.wake(60_010),Act::CheckPermission);
        let mut m=Machine::new();
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Remeasure),0);
        assert_eq!(m.step(Input::Measured("computer_too_busy_to_measure"),0).1,Act::Wait(Some(600_000)));
        assert_eq!(m.wake(600_000),Act::Measure);
        // A code with no named retry waits for the owner.
        let mut m=Machine::new();
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Remeasure),0);
        assert_eq!(m.step(Input::Measured("measurement_failed"),0).1,Act::Wait(None));
    }
    #[test]fn gave_way_waits_for_the_owner_and_then_takes_work_again(){
        let mut m=Machine::new();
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
        let mut m=Machine::new();
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        for n in 1..=2u64{
            let _=m.step(Input::Permission(Permission::Allowed),n);
            assert_eq!(m.step(Input::StreamEnded(StreamEnd::Unsettled),n),
                (vec![Line::NotAccepting("recovery_required")],Act::Wait(Some(60_000+n))));
            assert_eq!(m.wake(60_000+n),Act::CheckPermission);
        }
        let _=m.step(Input::Permission(Permission::Allowed),3);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Unsettled),3),
            (vec![Line::Result("uncertain")],Act::Exit));
    }
    #[test]fn a_failed_session_is_tried_once_more_then_waits(){
        let mut m=Machine::new();
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        let _=m.step(Input::Permission(Permission::Allowed),0);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Failed),0).1,Act::CheckPermission);
        let _=m.step(Input::Permission(Permission::Allowed),0);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Failed),0).1,Act::Wait(Some(60_000)));
    }
    fn ready(at:u64)->Machine{
        let mut m=Machine::new();
        for input in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken),
            Input::Permission(Permission::Allowed)]{let _=m.step(input,at);}
        m
    }
    #[test]fn a_session_that_ends_at_once_without_work_is_not_opened_again_at_once(){
        let mut m=ready(1_000);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),1_005),(vec![],Act::Wait(Some(11_000))));
        assert_eq!(m.wake(10_999),Act::Wait(Some(11_000)));
        assert_eq!(m.wake(11_000),Act::CheckPermission);
        let mut m=ready(1_000);let _=m.step(Input::Unit(UnitEvent::Working),1_001);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),1_005).1,Act::CheckPermission);
        let mut m=ready(1_000);
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::Ended),11_000).1,Act::CheckPermission);
    }
    #[test]fn after_giving_way_the_owner_comes_first_however_the_session_ends(){
        for end in [StreamEnd::Ended,StreamEnd::Failed,StreamEnd::Unsettled]{
            let mut m=ready(0);let _=m.step(Input::Unit(UnitEvent::GaveWay),1);
            assert_eq!(m.step(Input::StreamEnded(end),2).1,Act::WaitOwnerIdle,"{end:?}");
        }
    }
    #[test]fn a_used_up_day_is_said_and_asked_again_at_the_next_one(){
        let mut m=ready(0);
        let retry=86_400_000u64;
        assert_eq!(m.step(Input::StreamEnded(StreamEnd::AllowanceUsed{retry_at_ms:retry}),10),
            (vec![Line::NotAccepting("allowance_used")],Act::Wait(Some(retry))));
        assert!(!m.may_claim());
        for input in [Input::Permission(Permission::Allowed),Input::Unit(UnitEvent::Working)]{
            assert_ne!(m.step(input,11).1,Act::Stream);
        }
        assert_eq!(m.wake(retry-1),Act::Wait(Some(retry)));
        assert_eq!(m.wake(retry),Act::CheckPermission);
    }
    #[test]fn a_used_up_day_at_permission_also_waits_for_the_next_one(){
        let mut m=Machine::new();
        let _=m.step(Input::Consent(Consent::Given),0);
        let _=m.step(Input::Record(RecordState::Usable),0);
        let _=m.step(Input::Reported(ReportEnd::Taken),0);
        let retry=86_400_000u64;
        assert_eq!(m.step(Input::Permission(Permission::AllowanceUsed{retry_at_ms:retry}),10),
            (vec![Line::NotAccepting("allowance_used")],Act::Wait(Some(retry))));
        assert_eq!(m.wake(retry),Act::CheckPermission);
    }
    #[test]fn a_silent_hub_at_start_is_not_a_refusal(){
        let mut m=Machine::new();
        assert_eq!(m.step(Input::Consent(Consent::HubUnreachable),5),
            (vec![Line::NotAccepting("hub_unreachable")],Act::Wait(Some(60_005))));
        assert_eq!(m.wake(60_005),Act::Consent);
        assert_eq!(m.step(Input::Consent(Consent::Given),60_006).1,Act::Record);
        let mut m=Machine::new();
        assert_eq!(m.step(Input::Consent(Consent::Unusable),0),(vec![Line::Result("uncertain")],Act::Exit));
    }
    #[test]fn plugging_in_goes_on_by_itself(){
        let mut m=Machine::new();
        for input in [Input::Consent(Consent::Given),Input::Record(RecordState::Usable),Input::Reported(ReportEnd::Taken)]{let _=m.step(input,0);}
        assert_eq!(m.step(Input::Permission(Permission::OnBattery),0).1,Act::Wait(Some(10_000)));
        assert_eq!(m.wake(10_000),Act::CheckPermission);
        assert_eq!(m.step(Input::Permission(Permission::OnBattery),10_000).0,vec![]);
        let _=m.wake(20_000);
        assert_eq!(m.step(Input::Permission(Permission::Allowed),20_000),(vec![Line::Ready],Act::Stream));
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
