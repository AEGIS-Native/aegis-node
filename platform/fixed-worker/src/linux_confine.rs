//! The one Linux x86_64 system call filter of the node. Also compiled into
//! platform/linux-slot by path: one source, never a copy.
// Permit anonymous allocator operations, time and termination. Only read
// the stdin pipe and write the result pipe. No path, exec or socket calls.
pub fn confine() -> bool {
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
        SYS_nanosleep,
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
    // Anonymous allocator fallback (large or brk-failed malloc) may map
    // memory, never executable memory.
    code.extend([
        eq(SYS_mmap as u32, 0, 4),
        load(32),
        ins((BPF_JMP | BPF_JSET | BPF_K) as u16, 1, 0, PROT_EXEC as u32),
        ret(allow),
        ret(deny),
    ]);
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
