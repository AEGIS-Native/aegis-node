//! One fixed workload shared by all packaged worker targets.
//! No mission-provided algorithm, input, network, filesystem or executable.
use sha2::{Digest,Sha256};
use std::time::Instant;

pub const WORKLOAD:&str="sha256-zero-16m-v1";
const EXPECTED:&str="080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e";
pub fn artifact()->String{format!("{WORKLOAD} SHA256={EXPECTED}")}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect::<String>()}
pub fn compute(deadline:Instant)->bool{compute_checked(deadline,||true)}
pub(crate) fn compute_checked(deadline:Instant,mut safe:impl FnMut()->bool)->bool{
    let mut h=Sha256::new();let block=[0u8;65536];
    for _ in 0..256{
        if Instant::now()>=deadline||!safe(){return false;}
        h.update(std::hint::black_box(&block));
    }
    Instant::now()<deadline&&safe()&&hex(&h.finalize())==EXPECTED
}
