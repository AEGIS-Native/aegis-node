//! 46683. Private fixed worker, no archive paths reach the filesystem.
use super::{child_limits, hex};
use libc::{c_char, c_int, c_uint, c_ulong, c_void};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub const INVENTORY: &str = "linux-inventory-v1";
const EXPANDED: usize = 20480;
const MAX_INPUT: usize = 6687;
const MAX_OUTPUT: usize = 1024;
const FILES: [&str; 4] = ["README.md", "SHA256SUMS", "node1.config.json", "node1.mjs"];

// Exact request identities are part of this operation version. No fallback
// to a caller-supplied path, digest or archive type.
fn pin(id: &str) -> Option<(usize, &'static str)> {
    match id {
        "LNX-46683-A" => Some((
            6344,
            "0a32fad72a30005f467f6870f5fa510fda3629c7fa319149afc44ca66db63bde",
        )),
        "LNX-46683-B" => Some((
            6687,
            "a4f14268da310651b8fb63dfc7c6f73697bc6740345de0601efe4034fc49d7aa",
        )),
        _ => None,
    }
}

// System zlib z_stream ABI, Linux x86_64. Null allocators select zlib defaults.
#[repr(C)]
struct Stream {
    input: *const u8,
    available: c_uint,
    consumed: c_ulong,
    output: *mut u8,
    space: c_uint,
    produced: c_ulong,
    message: *const c_char,
    state: *mut c_void,
    alloc: Option<unsafe extern "C" fn(*mut c_void, c_uint, c_uint) -> *mut c_void>,
    free: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    opaque: *mut c_void,
    kind: c_int,
    checksum: c_ulong,
    reserved: c_ulong,
}
#[link(name = "z")]
extern "C" {
    fn zlibVersion() -> *const c_char;
    fn inflateInit2_(s: *mut Stream, bits: c_int, version: *const c_char, size: c_int) -> c_int;
    fn inflate(s: *mut Stream, flush: c_int) -> c_int;
    fn inflateEnd(s: *mut Stream) -> c_int;
}
fn expand(input: &[u8]) -> Option<[u8; EXPANDED]> {
    if input.len() > MAX_INPUT {
        return None;
    }
    let mut out = [0u8; EXPANDED];
    // SAFETY: all fields have valid zero representations. Both buffers
    // outlive the one synchronous inflate call. No growing output buffer.
    unsafe {
        let mut s: Stream = std::mem::zeroed();
        s.input = input.as_ptr();
        s.available = input.len() as _;
        s.output = out.as_mut_ptr();
        s.space = out.len() as _;
        if inflateInit2_(
            &mut s,
            31,
            zlibVersion(),
            std::mem::size_of::<Stream>() as _,
        ) != 0
        {
            return None;
        }
        let rc = inflate(&mut s, 4); // Z_FINISH must reach Z_STREAM_END
        let end = inflateEnd(&mut s);
        if rc != 1 || end != 0 || s.available != 0 || s.space != 0 {
            return None;
        }
    }
    Some(out)
}

fn octal(bytes: &[u8]) -> Option<usize> {
    bytes.iter().try_fold(0usize, |v, &b| {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        v.checked_mul(8)?.checked_add((b - b'0') as usize)
    })
}
fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}
fn members(mut data: &[u8]) -> Option<BTreeMap<&'static str, &[u8]>> {
    if data.len() != EXPANDED {
        return None;
    }
    let mut files = BTreeMap::new();
    for _ in 0..4 {
        let h = data.get(..512)?;
        let name = FILES
            .into_iter()
            .find(|n| h.starts_with(n.as_bytes()) && zero(&h[n.len()..100]))?;
        let checksum = h[..148]
            .iter()
            .chain(&h[156..])
            .map(|&b| usize::from(b))
            .sum::<usize>()
            + 8 * 32;
        if h[156] != b'0'
            || !zero(&h[157..257])
            || &h[257..265] != b"ustar  \0"
            || !zero(&h[345..])
            || h[135] != 0
            || &h[154..156] != b"\0 "
            || octal(&h[148..154])? != checksum
        {
            return None;
        }
        let size = octal(&h[124..135])?;
        data = &data[512..];
        let body = data.get(..size)?;
        let padded = size.checked_next_multiple_of(512)?;
        if !zero(data.get(size..padded)?) || files.insert(name, body).is_some() {
            return None;
        }
        data = &data[padded..];
    }
    if data.len() < 1024 || !zero(data) {
        return None;
    }
    Some(files)
}

fn digest(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}
fn verify(files: &BTreeMap<&str, &[u8]>) -> Option<()> {
    let manifest = std::str::from_utf8(files.get("SHA256SUMS")?)
        .ok()?
        .strip_suffix('\n')?;
    let mut lines: Vec<_> = manifest.split('\n').take(4).collect();
    lines.sort_unstable();
    let mut expected: Vec<_> = files
        .iter()
        .filter(|(k, _)| **k != "SHA256SUMS")
        .map(|(k, v)| format!("{}  {k}", digest(v)))
        .collect();
    expected.sort_unstable();
    (lines.len() == 3 && lines == expected).then_some(())
}
fn inventory(id: &str, input: &[u8]) -> Option<String> {
    let (size, sha) = pin(id)?;
    if input.len() != size || digest(input) != sha {
        return None;
    }
    let bytes = expand(input)?;
    let files = members(&bytes)?;
    verify(&files)?;
    // All interpolated strings are fixed ASCII identifiers or lowercase hex.
    let rows = files
        .iter()
        .map(|(name, data)| {
            format!(
                r#"{{"path":"{name}","bytes":{},"sha256":"{}"}}"#,
                data.len(),
                digest(data)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let out = format!(
        r#"{{"request_id":"{id}","input_sha256":"{sha}","files":[{rows}],"manifest_valid":true}}"#
    );
    (out.len() <= MAX_OUTPUT).then_some(out)
}

// Permit anonymous allocator operations, time and termination. Only read
// the stdin pipe and write the result pipe. No path, exec or socket calls.
fn confine() -> bool {
    use libc::*;
    let ins = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    let load = |offset| ins((BPF_LD | BPF_W | BPF_ABS) as u16, 0, 0, offset);
    let eq = |v, yes, no| ins((BPF_JMP | BPF_JEQ | BPF_K) as u16, yes, no, v);
    let ret = |v| ins((BPF_RET | BPF_K) as u16, 0, 0, v);
    let deny = SECCOMP_RET_KILL_PROCESS;
    let allow = SECCOMP_RET_ALLOW;
    let mut code = vec![load(4), eq(0xc000003e, 1, 0), ret(deny), load(0)];
    for nr in [
        SYS_exit,
        SYS_exit_group,
        SYS_rt_sigreturn,
        SYS_brk,
        SYS_munmap,
        SYS_madvise,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_futex,
        SYS_getppid,
        SYS_rt_sigprocmask,
        SYS_sigaltstack,
    ] {
        code.extend([eq(nr as u32, 0, 1), ret(allow)]);
    }
    for (nr, fd) in [(SYS_read, 0), (SYS_write, 1)] {
        code.extend([
            eq(nr as u32, 0, 4),
            load(16),
            eq(fd, 0, 1),
            ret(allow),
            ret(deny),
        ]);
    }
    code.push(ret(deny));
    let prog = sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: single-threaded fixed worker, filter is copied synchronously.
    unsafe {
        prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const sock_fprog,
            0,
            0,
        ) == 0
    }
}

pub fn inventory_child(parent: u32, guard: u32, memory: u64, wall_ms: u64, id: &str) -> i32 {
    if pin(id).is_none()
        || guard != 1
        || memory != 64 * 1024 * 1024
        || wall_ms == 0
        || wall_ms > 2000
    {
        return 21;
    }
    let rc = child_limits(parent, guard, memory, wall_ms);
    if rc != 0 {
        return rc;
    }
    let end = Instant::now() + Duration::from_millis(wall_ms);
    for fd in [0, 1] {
        // SAFETY: fstat initializes st on success.
        unsafe {
            let mut st = std::mem::MaybeUninit::uninit();
            if libc::fstat(fd, st.as_mut_ptr()) != 0
                || st.assume_init().st_mode & libc::S_IFMT != libc::S_IFIFO
            {
                return 22;
            }
        }
        if !super::set_nonblocking(fd) {
            return 22;
        }
    }
    let mut bytes = [0u8; MAX_INPUT + 1];
    let mut used = 0;
    if !confine() {
        return 23;
    }
    loop {
        if Instant::now() >= end || used > MAX_INPUT {
            return 24;
        }
        // SAFETY: the slice always includes the one-byte overflow sentinel.
        let buf = &mut bytes[used..];
        let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
        if n == 0 {
            break;
        }
        if n < 0 {
            match std::io::Error::last_os_error().kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                _ => return 24,
            }
        }
        used += n as usize;
    }
    let Some(out) = inventory(id, &bytes[..used]) else {
        return 24;
    };
    if Instant::now() >= end || unsafe { libc::getppid() } != parent as i32 {
        return 24;
    }
    // SAFETY: out remains borrowed through the single atomic pipe write.
    if unsafe { libc::write(1, out.as_ptr().cast(), out.len()) } != out.len() as isize {
        return 24;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seal(h: &mut [u8]) {
        h[148..156].fill(b' ');
        let sum: usize = h[..512].iter().map(|&b| usize::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }
    fn archive() -> Vec<u8> {
        let mut v = vec![0; EXPANDED];
        let sums = FILES
            .iter()
            .filter(|n| **n != "SHA256SUMS")
            .map(|name| format!("{}  {name}\n", digest(b"abc")))
            .collect::<String>();
        for (i, n) in FILES.iter().enumerate() {
            let h = &mut v[i * 1024..][..1024];
            h[..n.len()].copy_from_slice(n.as_bytes());
            let payload = if *n == "SHA256SUMS" {
                sums.as_bytes()
            } else {
                b"abc"
            };
            h[124..135].copy_from_slice(format!("{:011o}", payload.len()).as_bytes());
            h[156] = b'0';
            h[257..265].copy_from_slice(b"ustar  \0");
            h[512..512 + payload.len()].copy_from_slice(payload);
            seal(h);
        }
        v
    }
    #[test]
    fn exact_regular_members_only() {
        let base = archive();
        assert_eq!(verify(&members(&base).unwrap()), Some(()));
        for (offset, byte) in [
            (0, b'/'),
            (156, b'1'),
            (156, b'2'),
            (156, b'x'),
            (157, 1),
            (345, 1),
            (124, b'7'),
            (129, b'8'),
            (520, 1),
            (4096, 1),
            (EXPANDED - 1, 1),
        ] {
            let mut bad = base.clone();
            bad[offset] = byte;
            seal(&mut bad);
            assert!(members(&bad).is_none(), "offset {offset}");
        }
        let mut bad = base.clone();
        bad.copy_within(0..1024, 1024);
        assert!(members(&bad).is_none());
        bad = base.clone();
        bad[148] ^= 1;
        assert!(members(&bad).is_none());
        for pos in [512, 1536, 2048 + 512, 3072 + 512] {
            let mut bad = base.clone();
            bad[pos] ^= 1;
            assert!(verify(&members(&bad).unwrap()).is_none());
        }
    }
    #[test]
    fn invalid_or_oversized_input_has_no_inventory() {
        assert!(inventory("LNX-46683-A", &[0; 6344]).is_none());
        assert!(inventory("LNX-46683-B", &[0; MAX_INPUT]).is_none());
        assert!(inventory("other", &[]).is_none());
        assert!(expand(&[0; MAX_INPUT + 1]).is_none());
        assert!(expand(&[0; MAX_INPUT]).is_none());
    }
}
