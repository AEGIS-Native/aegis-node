// wall.c: our own second wall inside the isolated process. Android's loader runs it before the first line of Node.js.
// It reads no setting: there is one wall, and nobody can ask for a wider one. A list of what is allowed. Starting programs, processes and sockets: an error. Tools of an attack on the kernel or on others: the process ends. All else: an error.
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#endif
#define NRS(x) (sizeof(x) / sizeof(*(x)))
static const int plain[] = { SYS_read, SYS_write, SYS_readv, SYS_writev, SYS_pread64, SYS_close, SYS_fstat, SYS_newfstatat, SYS_statx, SYS_fstatfs, SYS_lseek, SYS_faccessat, SYS_readlinkat, SYS_getdents64, SYS_getcwd,
  SYS_munmap, SYS_mremap, SYS_madvise, SYS_brk, SYS_mincore, SYS_membarrier, SYS_futex, SYS_set_robust_list, SYS_rseq, SYS_set_tid_address, SYS_exit, SYS_exit_group,
  SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn, SYS_rt_sigtimedwait, SYS_sigaltstack, SYS_restart_syscall, SYS_getpid, SYS_gettid, SYS_getppid, SYS_getuid, SYS_geteuid, SYS_getgid, SYS_getegid, SYS_getgroups,
  SYS_clock_gettime, SYS_clock_getres, SYS_clock_nanosleep, SYS_nanosleep, SYS_gettimeofday, SYS_sched_yield, SYS_sched_getaffinity, SYS_sched_getparam, SYS_sched_getscheduler, SYS_getpriority, SYS_getrusage, SYS_getrlimit, SYS_sysinfo, SYS_uname, SYS_getrandom,
  SYS_epoll_create1, SYS_epoll_ctl, SYS_epoll_pwait, SYS_eventfd2, SYS_pipe2, SYS_dup, SYS_dup3, SYS_ppoll, SYS_pselect6, SYS_umask,
#ifdef __x86_64__
  SYS_stat, SYS_lstat, SYS_access, SYS_readlink, SYS_poll, SYS_select, SYS_epoll_wait, SYS_pipe, SYS_dup2, SYS_arch_prctl, SYS_time, SYS_getpgrp,
#endif
};
static const int ends[] = { SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev, SYS_bpf, SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register, SYS_perf_event_open, SYS_userfaultfd, SYS_keyctl, SYS_add_key, SYS_request_key,
  SYS_mount, SYS_umount2, SYS_pivot_root, SYS_chroot, SYS_unshare, SYS_setns, SYS_init_module, SYS_finit_module, SYS_kexec_load, SYS_reboot, SYS_pidfd_open, SYS_pidfd_getfd, SYS_name_to_handle_at, SYS_open_by_handle_at, SYS_memfd_create, SYS_personality };
static struct sock_filter f[400]; static int n;
static void st(unsigned short c, unsigned k) { f[n++] = (struct sock_filter)BPF_STMT(c, k); }
static void jp(unsigned short c, unsigned k, unsigned char t, unsigned char e) { f[n++] = (struct sock_filter)BPF_JUMP(c, k, t, e); }
#define ERR(e) (SECCOMP_RET_ERRNO | (e))
#define ARG(i) (offsetof(struct seccomp_data, args) + 8 * (i))
#define EQ (BPF_JMP | BPF_JEQ | BPF_K)
#define SET (BPF_JMP | BPF_JSET | BPF_K)
#define LD (BPF_LD | BPF_W | BPF_ABS)
#define RET (BPF_RET | BPF_K)
// Any of `bits` in argument i: refused with e. Otherwise allowed.
static void without(int nr, int i, unsigned bits, unsigned e) { jp(EQ, nr, 0, 4); st(LD, ARG(i)); jp(SET, bits, 0, 1); st(RET, e); st(RET, SECCOMP_RET_ALLOW); }
static void one_of(int nr, int i, const unsigned *v, int c) { jp(EQ, nr, 0, 2 + 2 * c); st(LD, ARG(i)); for (int k = 0; k < c; k++) { jp(EQ, v[k], 0, 1); st(RET, SECCOMP_RET_ALLOW); } st(RET, ERR(EPERM)); }
__attribute__((constructor)) static void wall(void) {
  st(LD, offsetof(struct seccomp_data, arch)); jp(EQ, ARCH, 1, 0); st(RET, SECCOMP_RET_KILL_PROCESS); st(LD, offsetof(struct seccomp_data, nr));
  for (unsigned i = 0; i < NRS(plain); i++) { jp(EQ, plain[i], 0, 1); st(RET, SECCOMP_RET_ALLOW); }
  for (unsigned i = 0; i < NRS(ends); i++) { jp(EQ, ends[i], 0, 1); st(RET, SECCOMP_RET_KILL_PROCESS); }
  const unsigned w = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND; without(SYS_openat, 2, w, ERR(EACCES));
#ifdef __x86_64__
  without(SYS_open, 1, w, ERR(EACCES));
#endif
  // No memory becomes a program any more: Node.js here makes no machine code of its own, and Android's loader is done.
  without(SYS_mmap, 2, PROT_EXEC, ERR(EPERM)); without(SYS_mprotect, 2, PROT_EXEC, ERR(EPERM));
  // A thread, never a process: the kernel wants CLONE_VM and CLONE_SIGHAND with CLONE_THREAD.
  jp(EQ, SYS_clone, 0, 6); st(LD, ARG(0)); jp(SET, CLONE_THREAD, 0, 3); jp(SET, CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET, 1, 0); st(RET, SECCOMP_RET_ALLOW); st(RET, ERR(EPERM)); st(RET, ERR(EPERM));
  jp(EQ, SYS_clone3, 0, 1); st(RET, ERR(ENOSYS));
  // prlimit64 may read a limit and set none; only of this process.
  jp(EQ, SYS_prlimit64, 0, 8); st(LD, ARG(0)); jp(EQ, 0, 0, 4); st(LD, ARG(2)); jp(EQ, 0, 0, 2); st(LD, ARG(2) + 4); jp(EQ, 0, 1, 0); st(RET, ERR(EPERM)); st(RET, SECCOMP_RET_ALLOW);
  static const unsigned io[] = { 0x5421 /* FIONBIO */, 0x5451 /* FIOCLEX */, 0x5450 /* FIONCLEX */, 0x541b /* FIONREAD */, 0x5401 /* TCGETS */, 0x5413 /* TIOCGWINSZ */ }, fc[] = { F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC, F_DUPFD },
    pr[] = { PR_SET_NAME, PR_GET_NAME, PR_GET_DUMPABLE, 0x53564d41 /* PR_SET_VMA */ };
  one_of(SYS_ioctl, 1, io, NRS(io)); one_of(SYS_fcntl, 1, fc, NRS(fc)); one_of(SYS_prctl, 0, pr, NRS(pr));
  // A signal to a thread of this process alone: bionic's abort.
  jp(EQ, SYS_tgkill, 0, 4); st(LD, ARG(0)); jp(EQ, (unsigned)getpid(), 0, 1); st(RET, SECCOMP_RET_ALLOW); st(RET, ERR(EPERM));
  st(RET, ERR(EPERM));
  struct sock_fprog p = { (unsigned short)n, f };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &p)) { static const char s[] = "WALL FAILED\n"; write(2, s, sizeof s - 1); _exit(97); } // no wall, no run
}
