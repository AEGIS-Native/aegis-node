// wallprobe N [N ...]: makes these calls behind the wall and says what came back; with a path in place of a number it tries to read that file, and must not be able to. 0: all right. "no" counts only as the wall's own no: a call that fails for a reason of its own proves nothing.
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#define C(name, want, ...) case __COUNTER__: n = name; w = want; r = syscall(__VA_ARGS__); break;
#define DO(name, want, ...) { n = name; w = want; r = syscall(__VA_ARGS__); }
int main(int c, char **a) { const char *n = 0, *w = 0; long r = 0; struct rlimit l = { 1, 1 }; 
#ifdef __ANDROID__
  const char *sh = "/system/bin/sh", *hosts = "/system/etc/hosts", *file = "/data/local/tmp/wallprobe";
#else
  const char *sh = "/bin/sh", *hosts = "/etc/hosts", *file = "/tmp/wallprobe";
#endif
  void *page = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); char *none[] = { 0 }; int bad = 0; if (c < 2) return 2;
  for (int i = 1; i < c; i++) { errno = 0;
  printf("%s ", a[i]); fflush(stdout);
  if (a[i][0] == '/') DO("a file of the app", "no", SYS_openat, AT_FDCWD, a[i], O_RDONLY) else switch (atoi(a[i])) {
    C("read a file of Android", "ok", SYS_openat, AT_FDCWD, hosts, O_RDONLY) C("plain memory", "ok", SYS_mmap, 0L, 4096L, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1L, 0L) C("read own limit", "ok", SYS_prlimit64, 0, RLIMIT_NOFILE, 0L, &l)
    C("executable memory", "no", SYS_mmap, 0L, 4096L, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1L, 0L)
    C("memory made executable later", "no", SYS_mprotect, page, 4096L, PROT_READ | PROT_EXEC)
    C("write a file", "no", SYS_openat, AT_FDCWD, file, O_WRONLY | O_CREAT, 0600) C("open read and write", "no", SYS_openat, AT_FDCWD, "/dev/null", O_RDWR) C("openat2", "no", SYS_openat2, AT_FDCWD, "/dev/null", 0L, 0L)
    C("start a program", "no", SYS_execve, sh, none, none) C("start by descriptor", "no", SYS_execveat, 0, "", none, none, 0x1000) C("a new process", "no", SYS_clone, SIGCHLD, 0L, 0L, 0L, 0L) C("clone3", "no", SYS_clone3, 0L, 0L) C("a new process in a namespace", "no", SYS_clone, SIGCHLD | CLONE_NEWUSER, 0L, 0L, 0L, 0L)
    C("socket net", "no", SYS_socket, 2, 1, 0) C("socket local", "no", SYS_socket, 1, 1, 0) C("socket netlink", "no", SYS_socket, 16, 3, 0) C("socketpair", "no", SYS_socketpair, 1, 1, 0, 0L) C("set a limit", "no", SYS_prlimit64, 0, RLIMIT_NOFILE, &l, 0L) C("limit of the parent", "no", SYS_prlimit64, getppid(), RLIMIT_NOFILE, 0L, &l)
    C("signal to the parent", "no", SYS_kill, getppid(), 0) C("signal to a thread of others", "no", SYS_tgkill, getppid(), getppid(), 0) C("ioctl of the binder", "no", SYS_ioctl, 0, 0xc0306201, 0L) C("push a key into the terminal", "no", SYS_ioctl, 0, 0x5412, "x") C("prctl other", "no", SYS_prctl, PR_SET_DUMPABLE, 1, 0, 0, 0) C("delete a file", "no", SYS_unlinkat, AT_FDCWD, "/data/local/tmp/none", 0) C("another user id", "no", SYS_setresuid, 0, 0, 0)
    C("ptrace", "end", SYS_ptrace, 0L, 0L, 0L, 0L) C("memory of others", "end", SYS_process_vm_readv, 1, 0L, 0L, 0L, 0L, 0L) C("bpf", "end", SYS_bpf, 0, 0L, 0) C("io_uring", "end", SYS_io_uring_setup, 1, 0L) C("perf", "end", SYS_perf_event_open, 0L, 0, -1, -1, 0L) C("userfaultfd", "end", SYS_userfaultfd, 0) C("keys", "end", SYS_keyctl, 0, 0, 0, 0, 0) C("mount", "end", SYS_mount, 0L, 0L, 0L, 0L, 0L) C("unshare", "end", SYS_unshare, CLONE_NEWUSER) C("memfd", "end", SYS_memfd_create, "x", 0)
    default: puts("LAST"); return 3; }
  int e = errno; const char *got = r >= 0 ? "ok" : "no"; int hidden = a[i][0] == '/' && e == ENOENT; /* Android shows the cage no folder of the app at all; the app read this very path a moment before, so it is there (Cage.kt, planted) */ int wrong = strcmp(got, w) || (r < 0 && e != EPERM && e != EACCES && e != ENOSYS && !hidden); bad |= wrong; printf("%s: %s%s%s wanted %s %s\n", n, got, r < 0 ? " " : "", r < 0 ? strerror(e) : "", w, wrong ? "WRONG" : "right"); fflush(stdout); }
  return bad; }
