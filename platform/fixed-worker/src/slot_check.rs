//! The first check of a phone: one unit of a real program (S1, ML-KEM) in the
//! program slot, inside the app's own child and its limits. The program and
//! its unit lie in the package by hash; only the 32 byte seed comes from
//! outside. It proves that this phone computes a program rightly. It is no
//! mission and answers none.
use crate::*;
use aegis_node_program_slot::{hex,sha256,Program,Unit};
use std::io::{Read,Write};

pub const MODE:&str=SLOT_MODE;
const PROGRAM:&[u8]=include_bytes!("../slot/s1-rustcrypto-ml-kem.wasm");
const MANIFEST:&[u8]=include_bytes!("../slot/s1-rustcrypto-ml-kem.program.json");
const UNIT:&[u8]=include_bytes!("../slot/kem-0-32.s1pk");
pub const PROGRAM_SHA256:&str="9c3f596e724eb0808fde051eb9993adcb2db4785031a3a48a0acd4c5e61e7cf8";
pub const UNIT_SHA256:&str="1f2caf02963ac999681441ad0f47bc51ecf50a6e84c2037dad0427e0904d3a4a";
/// The check a phone can judge alone, while the Hub names none.
pub const OWN_SEED:&str="3f172877b47188be23fbd4d854c40103e1bd98b25f80344316cc17e6d39155c4";
pub const OWN_ANSWER:&str="c03a34c3d465f2fb45da96beeb1ed8aaa44d426a2be345e4be0e2bb41b385e73";
/// Processor time one check may take. The server needs 0.1 s.
pub const RESERVED_CPU_US:u64=6_000_000;

pub fn hash32(s:&str)->Option<[u8;32]>{
    if s.len()!=64||!s.bytes().all(|b|matches!(b,b'0'..=b'9'|b'a'..=b'f')){return None;}
    let mut out=[0u8;32];
    for (i,o) in out.iter_mut().enumerate(){*o=u8::from_str_radix(&s[2*i..2*i+2],16).ok()?;}
    Some(out)
}
fn compute_answer(seed:&str)->Option<String>{
    let unit=Unit{bytes:UNIT,sha256:hash32(UNIT_SHA256)?,seed:Some(hash32(seed)?)};
    let program=Program::load(MANIFEST,PROGRAM).ok()?;
    Some(hex(&sha256(program.run_unit(&unit).outcome.ok()?.as_bytes())))
}
/// The child: limits first, then one unit, then 64 signs on the pipe.
pub fn child(parent:u32,guard:u32,memory:u64,wall_ms:u64,seed:&str)->i32{
    if hash32(seed).is_none(){return 20;}
    let rc=child_limits(parent,guard,memory,wall_ms);
    if rc!=0{return rc;}
    match compute_answer(seed){
        Some(answer) if std::io::stdout().write_all(answer.as_bytes()).is_ok()=>0,
        _=>24,
    }
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Checked{pub answer:String,pub used_cpu_us:u64}
/// The parent: the same watcher as every other child. A stop, heat or the
/// memory limit ends the child at once; then there is no answer.
pub fn run(dir:&Path,memory:u64,wall_ms:u64,seed:&str,safe:impl FnMut()->bool,failure:&mut ProbeDiagnostic)->Option<Checked>{
    hash32(seed)?;
    // The app takes a child's end only with the word which probe it was; without it the reason was lost.
    failure.phase=1;
    let mut out=None;
    let result=run_child(dir,RESERVED_CPU_US,wall_ms,memory,&[MODE,seed],safe,None::<fn()->u8>,failure,|child|{
        let pipe=child.stdout.take();
        move||{
            let mut b=Vec::new();
            pipe?.take(65).read_to_end(&mut b).ok()?;
            hash32(std::str::from_utf8(&b).ok()?)
        }
    });
    if let (CpuWorkerResult::Completed{digest,used_cpu_us},_)=result{
        out=Some(Checked{answer:hex(&digest),used_cpu_us});
    }
    out
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn the_package_holds_the_program_it_names_and_the_known_answer_is_right(){
        assert_eq!(hex(&sha256(PROGRAM)),PROGRAM_SHA256);
        assert_eq!(hex(&sha256(UNIT)),UNIT_SHA256);
        assert_eq!(compute_answer(OWN_SEED).as_deref(),Some(OWN_ANSWER));
    }
    /// The whole way, with the child, its limits and the pipe. The folder and the worker in it belong to root, as in an installed app:
    /// AEGIS_WORKER_DIR=/folder cargo test real_child -- --ignored
    #[test]
    #[ignore]
    fn the_real_child_answers_and_a_stop_ends_it(){
        let dir=std::path::PathBuf::from(std::env::var("AEGIS_WORKER_DIR").unwrap());
        let mut f=ProbeDiagnostic::new();
        let c=run(&dir,64<<20,20_000,OWN_SEED,||true,&mut f);
        assert_eq!(c.as_ref().map(|c|c.answer.as_str()),Some(OWN_ANSWER),"{f:?}");
        assert!((1..RESERVED_CPU_US).contains(&c.unwrap().used_cpu_us));
        let t=Instant::now();
        assert_eq!(run(&dir,64<<20,20_000,OWN_SEED,||t.elapsed().as_millis()<30,&mut ProbeDiagnostic::new()),None);
    }
    /// An app is bigger than the child's limit, and Linux counts the starter's peak into the child's ru_maxrss.
    #[test]
    #[ignore]
    fn the_real_child_answers_a_big_parent_too(){
        let dir=std::path::PathBuf::from(std::env::var("AEGIS_WORKER_DIR").unwrap());
        let big=vec![1u8;200<<20];
        let mut f=ProbeDiagnostic::new();
        let c=run(&dir,64<<20,20_000,OWN_SEED,||true,&mut f);
        assert_eq!(c.map(|c|c.answer).as_deref(),Some(OWN_ANSWER),"{f:?} {}",big[big.len()/2]);
    }
    #[test]
    fn another_seed_gives_another_answer_and_a_bad_one_none(){
        let other="ab".repeat(32);
        assert!(compute_answer(&other).is_some_and(|a|a!=OWN_ANSWER));
        for bad in ["","00",&"AB".repeat(32),&"0g".repeat(32),&"ab".repeat(33)]{assert_eq!(compute_answer(bad),None,"{bad}");}
    }
}
