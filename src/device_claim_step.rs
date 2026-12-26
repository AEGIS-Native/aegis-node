//! From the hold in the ledger to the claim on the wire, in one order for the
//! whole step. Pure: the host brings the look, the mark, the send and the
//! release, and every way out is tested here on any computer.
//!
//! The hold is written already. What was good is looked at, the message is
//! marked as begun, it is looked at again (writing took its time), the claim is
//! sent. No claim is sent without a written mark. When it is known here that
//! none was sent, the mark goes back first and the hold after it: a cut between
//! the two leaves a hold, which is slow and loses nothing.

/// How a claim ended when it did not succeed. Only an answered refusal proves
/// that no lease exists; silence, a cut or a server error prove nothing.
/// NotSent: this computer's own gate said no, so no request left it at all.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ClaimFailure{Refused,NotSent,Unknown}
/// The mark on the message that a job is worked on.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Mark{Begin,TakeBack}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum ClaimStep{
    Claimed,
    /// The Hub's clear no; the hold is released.
    Refused,
    /// Nothing was sent, nothing is held, the message is as it was.
    NotBegun,
    /// Something could not be written, or the answer is unknown: left as it is for reconciliation.
    Open,
}
/// One look at what allows the claim. `safe` reads the consent and the power and takes its own time, so what ends by the
/// clock has to hold before it and after it.
pub(crate) fn look(mut clock:impl FnMut()->u64,safe:impl FnOnce()->bool,holds:impl Fn(u64)->bool)->bool{
    let at=clock();
    holds(at)&&safe()&&{let end=clock();end>=at&&holds(end)}
}
/// `good`, `mark` and `release` answer true only for what is so, or is written.
pub(crate) fn claim_step<S>(s:&mut S,mut good:impl FnMut(&mut S)->bool,mut mark:impl FnMut(&mut S,Mark)->bool,
    send:impl FnOnce(&mut S)->Result<(),ClaimFailure>,mut release:impl FnMut(&mut S)->bool)->ClaimStep{
    if !good(s){return if release(s){ClaimStep::NotBegun}else{ClaimStep::Open};}
    // A mark that failed half way may stand: it is never called "not begun".
    if !mark(s,Mark::Begin){let _=release(s);return ClaimStep::Open;}
    let sent=if good(s){send(s)}else{Err(ClaimFailure::NotSent)};
    match sent{
        Ok(())=>ClaimStep::Claimed,
        Err(ClaimFailure::Refused)=>if release(s){ClaimStep::Refused}else{ClaimStep::Open},
        Err(ClaimFailure::NotSent)=>if mark(s,Mark::TakeBack)&&release(s){ClaimStep::NotBegun}else{ClaimStep::Open},
        Err(ClaimFailure::Unknown)=>ClaimStep::Open,
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    /// `good` answers from the front; the four words say what fails; `log` keeps the order.
    struct World{good:Vec<bool>,fails:&'static str,answer:Result<(),ClaimFailure>,log:Vec<&'static str>,marked:bool,held:bool,sent:u32}
    fn walk(good:&[bool],fails:&'static str,answer:Result<(),ClaimFailure>)->(ClaimStep,World){
        let mut w=World{good:good.to_vec(),fails,answer,log:vec![],marked:false,held:true,sent:0};
        let end=claim_step(&mut w,|w|w.good.remove(0),|w,m|match m{
                Mark::Begin=>{w.log.push("mark");if w.fails.contains("mark"){return false;}w.marked=true;true}
                Mark::TakeBack=>{w.log.push("back");if w.fails.contains("back"){return false;}w.marked=false;true}},
            |w|{assert!(w.marked&&w.held,"a claim without a mark or a hold");
                if w.answer!=Err(ClaimFailure::NotSent){w.sent+=1;w.log.push("send");}w.answer},
            |w|{w.log.push("release");if w.fails.contains("release"){return false;}w.held=false;true});
        (end,w)
    }
    #[test]fn a_look_holds_at_its_end_too(){
        use std::cell::Cell;
        // (the look begins, safe() takes, its answer) with a sample that holds before 3000
        for (begin,takes,safe,good) in [(2_998u64,1u64,true,true),(2_998,2,true,false),(2_998,3,true,false),(3_000,0,true,false),(2_000,5,false,false),(2_000,0,true,true)]{
            let now=Cell::new(begin);let asked=Cell::new(false);
            assert_eq!(look(||now.get(),||{asked.set(true);now.set(now.get()+takes);safe},|t|t<3_000),good,"{begin} {takes} {safe}");
            assert_eq!(asked.get(),begin<3_000,"what is over is not asked for");
        }
        let mut times=[2_000u64,1_999].into_iter();
        assert!(!look(||times.next().unwrap(),||true,|t|t<3_000),"a clock that went back proves nothing");
        // The whole way: the mark ends at 2998, the second look needs 3 ms.
        for (takes,end) in [(1u64,ClaimStep::Claimed),(3,ClaimStep::NotBegun)]{
            struct T{now:u64,looks:u32,sent:u32,marked:bool,held:bool}
            let mut t=T{now:2_100,looks:0,sent:0,marked:false,held:true};
            let got=claim_step(&mut t,|t|{t.looks+=1;let now=Cell::new(t.now);let took=if t.looks==2{takes}else{0};
                    let good=look(||now.get(),||{now.set(now.get()+took);true},|t|t<3_000);t.now=now.get();good},
                |t,m|{t.marked=m==Mark::Begin;if t.marked{t.now=2_998;}true},|t|{t.sent+=1;Ok(())},|t|{t.held=false;true});
            assert_eq!((got,t.sent,t.marked,t.held),if end==ClaimStep::Claimed{(end,1,true,true)}else{(end,0,false,false)});
        }
    }
    #[test]fn every_way_from_the_hold_to_the_claim(){
        use ClaimFailure::*;
        type Row=(&'static [bool],&'static str,Result<(),ClaimFailure>,ClaimStep,&'static str,bool,bool);
        let rows:[Row;12]=[ // good, what fails, the answer | the end, the order, marked, held
            (&[true,true],"",Ok(()),ClaimStep::Claimed,"mark send",true,true),
            (&[true,true],"",Err(Unknown),ClaimStep::Open,"mark send",true,true),
            (&[true,true],"",Err(Refused),ClaimStep::Refused,"mark send release",true,false),
            (&[true,true],"release",Err(Refused),ClaimStep::Open,"mark send release",true,true),
            (&[false],"",Ok(()),ClaimStep::NotBegun,"release",false,false),
            (&[false],"release",Ok(()),ClaimStep::Open,"release",false,true),
            (&[true,false],"",Ok(()),ClaimStep::NotBegun,"mark back release",false,false), // power, sample or time gone while the mark was written
            (&[true,true],"",Err(NotSent),ClaimStep::NotBegun,"mark back release",false,false), // the gate closed meanwhile
            (&[true,false],"back",Ok(()),ClaimStep::Open,"mark back",true,true),
            (&[true,false],"release",Ok(()),ClaimStep::Open,"mark back release",false,true),
            (&[true],"mark",Ok(()),ClaimStep::Open,"mark release",false,false),
            (&[true],"mark release",Ok(()),ClaimStep::Open,"mark release",false,true)];
        for (good,fails,answer,end,order,marked,held) in rows{
            let (got,w)=walk(good,fails,answer);let name=format!("{good:?} {fails} {answer:?}");
            assert_eq!((got,w.log.join(" ").as_str(),w.marked,w.held),(end,order,marked,held),"{name}");
            assert_eq!(w.sent>0,order.contains("send"),"{name}");
            // Not begun is said only when all of it is gone.
            if got==ClaimStep::NotBegun{assert!(!w.marked&&!w.held&&w.sent==0,"{name}");}
        }
    }
}
