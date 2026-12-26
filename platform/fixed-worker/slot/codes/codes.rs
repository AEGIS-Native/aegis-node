// ADVANCE, slot/1. Binary constant-weight words as rows of an incidence matrix.
#![no_std]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }

struct Draw(u32);
impl Draw {
    fn next(&mut self, n: u32) -> u32 {
        let mut x=self.0;
        x^=x<<13; x^=x>>17; x^=x<<5;
        self.0=x;
        ((x as u64*n as u64)>>32) as u32
    }
    fn bit(&mut self, mut set:u32)->u32 {
        let rank=self.next(set.count_ones());
        for _ in 0..rank { set &= set-1; }
        set & set.wrapping_neg()
    }
}
const MAX:usize=64;
// Look for a code invariant under translations of equal coordinate blocks.
// One representative per orbit suffices to score all changed pairs.
// Power-of-two orders also permit translations of a binary vector space.
fn translate(word:u32,shift:u32,s:u32,width:u32,xor:bool)->u32 {
    let mask=u32::MAX>>(32-width);
    let mut image=word & !(u32::MAX>>(32-width*s));
    for j in 0..s {
        let to=if xor {j^shift} else {(j+shift)%s};
        image|=((word>>(width*j))&mask)<<(width*to);
    }
    image
}
fn orbit(draw:&mut Draw,n:u32,w:u32,cap:u32,k:usize,out:&mut [u32;MAX])->bool {
    let mut choices=[0;32];let mut len=0;
    for s in 2..=n {
        if k as u32%s==0 || (k as u32%s==1 && w%s==0 && k>s as usize) {
            choices[len]=s;len+=1;
        }
    }
    if len==0{return false}
    let s=choices[draw.next(len as u32) as usize];
    let size=s as usize;
    let width=n/s;
    let xor=s.is_power_of_two() && draw.next(2)==0;
    let groups=k/size;
    let mask=u32::MAX>>(32-n);
    if groups*size<k {out[k-1]=(1<<(w/s))-1;
        for j in 1..s {out[k-1]|=((1<<(w/s))-1)<<(width*j);}
    }
    for g in 0..groups {
        let mut a=0;
        for _ in 0..w {a|=draw.bit(mask^a)}
        for j in 0..size {out[g*size+j]=translate(a,j as u32,s,width,xor);}
    }
    let score=|r:&[u32],base:usize,a:u32| {
        let mut value=0;
        for (i,&other) in r.iter().enumerate() {
            if i>=base && i<base+size {
                if i!=base {value+=cost(a,translate(a,(i-base) as u32,s,width,xor),cap);}
            } else {value+=2*cost(a,other,cap);}
        }
        value
    };
    let steps=120000/(k+size*size);
    for step in 0..steps {
        let base=size*draw.next(groups as u32) as usize;
        let a=out[base]; let b=a^draw.bit(a)^draw.bit(mask^a);
        let before=score(&out[..k],base,a);
        let after=score(&out[..k],base,b);
        if after>before && draw.next(1000)>=(210u32 >> ((after-before-1).min(9))) * (steps-step) as u32/steps as u32 {continue}
        for j in 0..size {out[base+j]=translate(b,j as u32,s,width,xor);}
        if after==0 && (0..groups).all(|g|score(&out[..k],g*size,out[g*size])==0){return true}
    }
    false
}
fn cost(a:u32,b:u32,cap:u32)->i32 {
    let extra=(a&b).count_ones().saturating_sub(cap) as i32;
    extra*extra
}

// Column totals start as even as possible. A trade exchanges two different
// coordinates between two rows, preserving those totals and both weights.
fn search(draw:&mut Draw,n:u32,w:u32,cap:u32,k:usize,out:&mut [u32;MAX])->usize {
    if orbit(draw,n,w,cap,k,out){return k}
    let mut rows=[0u32;MAX];
    let mut at=0;
    for row in &mut rows[..k] {
        for _ in 0..w { *row |= 1<<at; at=(at+1)%n; }
    }
    let mut best=0;
    let steps=240000/k;
    for step in 0..steps {
        let i=draw.next(k as u32) as usize;
        let j=draw.next(k as u32) as usize;
        let a=rows[i]; let b=rows[j];
        if a==b {continue}
        let mask=draw.bit(a & !b) | draw.bit(b & !a);
        let x=a^mask; let y=b^mask;
        if step>=k*8 {
            let mut delta=0;
            for (p,&other) in rows[..k].iter().enumerate() {
                if p==i || p==j || (other&mask).count_ones()!=1 {continue}
                delta+=cost(x,other,cap)+cost(y,other,cap)-cost(a,other,cap)-cost(b,other,cap);
            }
            // Cool in integer steps. Neutral moves let a tight packing rearrange.
            if delta>0 && draw.next(10000) >= (1250u32 >> ((delta-1).min(6)*2)) * (steps-step) as u32 / steps as u32 {continue}
        }
        rows[i]=x;rows[j]=y;
        if step%8!=0 {continue}
        let mut chosen=[0;MAX];
        let mut used=0;
        for &r in &rows[..k] {
            if chosen[..used].iter().all(|&s| cost(r,s,cap)==0) {chosen[used]=r;used+=1;}
        }
        if used>best {
            out[..used].copy_from_slice(&chosen[..used]);best=used;
            if best==k {break}
        }
    }
    best
}

#[no_mangle] pub static SLOT_REC_PTR:u32=0;
#[no_mangle] pub static SLOT_REC_LEN:u32=0;
static mut INPUT:[u8;36]=[0;36];
static mut OUTPUT:[u8;1024]=[0;1024];
#[no_mangle] pub extern "C" fn slot_alloc(len:u32)->u32 {
    if len==36 {(&raw mut INPUT) as u32} else {0}
}
#[no_mangle] pub extern "C" fn slot_run(ptr:u32,len:u32,_prior:u32,prior_len:u32,resumed:u32)->u64 {
    if ptr!=slot_alloc(36)||len!=36||prior_len!=0||resumed!=0{return 0}
    // No imports or threads. The slot calls one unit at a time in its own instance.
    let bytes=unsafe{INPUT};
    let (n,d,w,k)=(bytes[32] as u32,bytes[33] as u32,bytes[34] as u32,bytes[35] as usize);
    if n>32||w==0||2*w>n||d<2||d%2!=0||d>2*w||!(2..=MAX).contains(&k){return 0}
    let mut seed=0x811c9dc5u32;
    for byte in bytes {seed=(seed^(byte as u32)).wrapping_mul(16777619);}
    let mut words=[0;MAX];
    let count=search(&mut Draw(seed.max(1)),n,w,w-d/2,k,&mut words);
    let output=unsafe{&mut *(&raw mut OUTPUT)};
    output[0]=b'[';let mut pos=1;
    for i in 0..count {
        let value=words[i];let mut j=i;
        while j>0 && words[j-1]>value {words[j]=words[j-1];j-=1;}
        words[j]=value;
    }
    for &word in &words[..count] {
        if pos>1 {output[pos]=b',';pos+=1;}
        let start=pos;let mut v=word;
        loop {output[pos]=b'0'+(v%10) as u8;pos+=1;v/=10;if v==0 {break}}
        output[start..pos].reverse();
    }
    output[pos]=b']';
    ((output.as_ptr() as u64)<<32)|(pos+1) as u64
}
