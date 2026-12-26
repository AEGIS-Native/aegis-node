use crate::{address_space, linux_confine::confine, HEAD, READY, UNIT};
use aegis_node_program_slot::{Fail, Program, Unit, MAX_PROGRAM, MAX_UNIT};
use std::sync::atomic::{AtomicI32, Ordering};

/// Exit codes: 21 arguments, 22 parent or pipes, 23 a limit or the filter
/// could not be set, 24 broken input, 25 program refused.
pub fn run(args: impl Iterator<Item = String>) -> i32 {
    let a: Vec<u64> = match args.map(|s| s.parse()).collect() {
        Ok(v) => v,
        Err(_) => return 21,
    };
    let [parent, cpu_s, memory] = a[..] else { return 21 };
    if parent < 2 || cpu_s == 0 || memory == 0 || memory > 64 << 20 || unsafe { libc::geteuid() } == 0 {
        return 21;
    }
    PARENT.store(parent as i32, Ordering::Relaxed);
    if let Err(rc) = limits(parent as i32, cpu_s, memory) {
        return rc;
    }
    if !confine() {
        return 23;
    }
    serve().unwrap_or_else(|rc| rc)
}
static PARENT: AtomicI32 = AtomicI32::new(0);

fn limits(parent: i32, cpu_s: u64, memory: u64) -> Result<(), i32> {
    // SAFETY: plain calls on this process with valid pointers.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 || libc::getppid() != parent || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(22);
        }
        for fd in [0, 1] {
            let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
            if libc::fstat(fd, st.as_mut_ptr()) != 0 || st.assume_init().st_mode & libc::S_IFMT != libc::S_IFIFO {
                return Err(22);
            }
        }
        // No idle priority, no work (contract section 3 step 4).
        let p: libc::sched_param = std::mem::zeroed();
        if libc::sched_setscheduler(0, libc::SCHED_IDLE, &p) != 0 || libc::sched_getscheduler(0) != libc::SCHED_IDLE {
            return Err(23);
        }
        for (what, value) in [(libc::RLIMIT_CORE, 0), (libc::RLIMIT_CPU, cpu_s), (libc::RLIMIT_AS, address_space(memory))] {
            let want = libc::rlimit { rlim_cur: value, rlim_max: value };
            let mut got: libc::rlimit = std::mem::zeroed();
            if libc::setrlimit(what, &want) != 0 || libc::getrlimit(what, &mut got) != 0 || got.rlim_cur != value || got.rlim_max != value {
                return Err(23);
            }
        }
        // The filter forbids mremap and mprotect. The C library uses them only
        // for allocations it maps on their own, so all memory comes from brk.
        if libc::mallopt(libc::M_MMAP_MAX, 0) != 1 {
            return Err(23);
        }
    }
    Ok(())
}

/// False at a clean end of input before the first byte.
fn fill(buf: &mut [u8]) -> Result<bool, i32> {
    let mut at = 0;
    while at < buf.len() {
        // SAFETY: the slice is valid for its length.
        let n = unsafe { libc::read(0, buf[at..].as_mut_ptr().cast(), buf.len() - at) };
        if n > 0 {
            at += n as usize;
        } else if n == 0 && at == 0 {
            return Ok(false);
        } else if n == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(24);
        }
    }
    Ok(true)
}
fn block(max: usize) -> Result<Vec<u8>, i32> {
    let mut n = [0u8; 4];
    if !fill(&mut n)? {
        return Err(24);
    }
    let n = u32::from_le_bytes(n) as usize;
    if n == 0 || n > max {
        return Err(24);
    }
    let mut v = vec![0; n];
    if fill(&mut v)? { Ok(v) } else { Err(24) }
}
fn send(b: &[u8]) -> Result<(), i32> {
    let mut at = 0;
    while at < b.len() {
        // SAFETY: the slice is valid for its length.
        let n = unsafe { libc::write(1, b[at..].as_ptr().cast(), b.len() - at) };
        if n > 0 {
            at += n as usize;
        } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(24);
        }
    }
    Ok(())
}
fn serve() -> Result<i32, i32> {
    let manifest = block(16384)?;
    let wasm = block(MAX_PROGRAM)?;
    let program = Program::load(&manifest, &wasm).map_err(|_| 25)?;
    drop(wasm);
    send(&[READY])?;
    // 1 or 0 for "has a seed", 32 seed bytes, 32 bytes of the unit's hash, the unit.
    let mut head = [0u8; 65];
    while fill(&mut head)? {
        let bytes = block(MAX_UNIT)?;
        if head[0] > 1 {
            return Err(24);
        }
        let mut seed = [0; 32];
        seed.copy_from_slice(&head[1..33]);
        let mut named = [0; 32];
        named.copy_from_slice(&head[33..]);
        let r = program.run_unit(&Unit { bytes: &bytes, sha256: named, seed: (head[0] == 1).then_some(seed) });
        // SAFETY: getppid has no arguments. A child without its parent stops.
        if unsafe { libc::getppid() } != PARENT.load(Ordering::Relaxed) {
            return Err(22);
        }
        let (kind, output) = match &r.outcome {
            Ok(text) => (0, text.as_bytes()),
            Err(f) => (match f { Fail::Fuel => 1, Fail::Trap => 2, Fail::Output => 3, Fail::Input => 4, Fail::Start => 5, Fail::NotStarted => 6 }, &[][..]),
        };
        let mut out = Vec::with_capacity(HEAD + output.len());
        out.extend([UNIT, kind]);
        out.extend(r.fuel.to_le_bytes());
        out.extend(r.resumes.to_le_bytes());
        out.extend((output.len() as u32).to_le_bytes());
        out.extend(output);
        send(&out)?;
    }
    Ok(0)
}
