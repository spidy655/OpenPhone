// OpenPhone Phase 2 (M2.3, SIGSYS fix) — seccomp-trap handler.
// See syscall_trap.h for the diagnosis and the emulation policy.
#include "syscall_trap.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <ucontext.h>
#include <unistd.h>

#include "elf_loader.h"

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1  // si_code for a seccomp-generated SIGSYS
#endif

namespace openphone::guest {

// Saved host thread pointer, defined in elf_loader.cpp (set by
// run_program_hooked before the fork). Declared here (not in the
// anonymous namespace below) so it refers to that same variable.
extern uintptr_t g_host_tp;

namespace {

std::string g_trap_log_path;

const char* syscall_name(long nr) {
    switch (nr) {
#ifdef SYS_mount
        case SYS_mount: return "mount";
#endif
#ifdef SYS_umount2
        case SYS_umount2: return "umount2";
#endif
#ifdef SYS_pivot_root
        case SYS_pivot_root: return "pivot_root";
#endif
#ifdef SYS_reboot
        case SYS_reboot: return "reboot";
#endif
#ifdef SYS_swapon
        case SYS_swapon: return "swapon";
#endif
#ifdef SYS_swapoff
        case SYS_swapoff: return "swapoff";
#endif
#ifdef SYS_mknod
        case SYS_mknod: return "mknod";
#endif
#ifdef SYS_mknodat
        case SYS_mknodat: return "mknodat";
#endif
#ifdef SYS_setns
        case SYS_setns: return "setns";
#endif
#ifdef SYS_unshare
        case SYS_unshare: return "unshare";
#endif
#ifdef SYS_sethostname
        case SYS_sethostname: return "sethostname";
#endif
#ifdef SYS_setdomainname
        case SYS_setdomainname: return "setdomainname";
#endif
#ifdef SYS_chroot
        case SYS_chroot: return "chroot";
#endif
#ifdef SYS_init_module
        case SYS_init_module: return "init_module";
#endif
#ifdef SYS_finit_module
        case SYS_finit_module: return "finit_module";
#endif
#ifdef SYS_delete_module
        case SYS_delete_module: return "delete_module";
#endif
#ifdef SYS_kexec_load
        case SYS_kexec_load: return "kexec_load";
#endif
#ifdef SYS_kexec_file_load
        case SYS_kexec_file_load: return "kexec_file_load";
#endif
#ifdef SYS_open_by_handle_at
        case SYS_open_by_handle_at: return "open_by_handle_at";
#endif
#ifdef SYS_name_to_handle_at
        case SYS_name_to_handle_at: return "name_to_handle_at";
#endif
#ifdef SYS_perf_event_open
        case SYS_perf_event_open: return "perf_event_open";
#endif
#ifdef SYS_bpf
        case SYS_bpf: return "bpf";
#endif
#ifdef SYS_ptrace
        case SYS_ptrace: return "ptrace";
#endif
#ifdef SYS_process_vm_readv
        case SYS_process_vm_readv: return "process_vm_readv";
#endif
#ifdef SYS_process_vm_writev
        case SYS_process_vm_writev: return "process_vm_writev";
#endif
#ifdef SYS_keyctl
        case SYS_keyctl: return "keyctl";
#endif
#ifdef SYS_add_key
        case SYS_add_key: return "add_key";
#endif
#ifdef SYS_request_key
        case SYS_request_key: return "request_key";
#endif
#ifdef SYS_quotactl
        case SYS_quotactl: return "quotactl";
#endif
#ifdef SYS_acct
        case SYS_acct: return "acct";
#endif
#ifdef SYS_vhangup
        case SYS_vhangup: return "vhangup";
#endif
#ifdef SYS_syslog
        case SYS_syslog: return "syslog";
#endif
#ifdef SYS_io_setup
        case SYS_io_setup: return "io_setup";
#endif
#ifdef SYS_io_destroy
        case SYS_io_destroy: return "io_destroy";
#endif
#ifdef SYS_io_submit
        case SYS_io_submit: return "io_submit";
#endif
#ifdef SYS_io_cancel
        case SYS_io_cancel: return "io_cancel";
#endif
#ifdef SYS_io_getevents
        case SYS_io_getevents: return "io_getevents";
#endif
#ifdef SYS_userfaultfd
        case SYS_userfaultfd: return "userfaultfd";
#endif
#ifdef SYS_seccomp
        case SYS_seccomp: return "seccomp";
#endif
#ifdef SYS_close_range
        case SYS_close_range: return "close_range";
#endif
#ifdef SYS_openat2
        case SYS_openat2: return "openat2";
#endif
#ifdef SYS_epoll_pwait2
        case SYS_epoll_pwait2: return "epoll_pwait2";
#endif
#ifdef SYS_preadv2
        case SYS_preadv2: return "preadv2";
#endif
#ifdef SYS_pwritev2
        case SYS_pwritev2: return "pwritev2";
#endif
#ifdef SYS_clone3
        case SYS_clone3: return "clone3";
#endif
#ifdef SYS_faccessat2
        case SYS_faccessat2: return "faccessat2";
#endif
#ifdef SYS_personality
        case SYS_personality: return "personality";
#endif
#ifdef SYS_modify_ldt
        case SYS_modify_ldt: return "modify_ldt";
#endif
#ifdef SYS_ioperm
        case SYS_ioperm: return "ioperm";
#endif
#ifdef SYS_iopl
        case SYS_iopl: return "iopl";
#endif
#ifdef SYS_nfsservctl
        case SYS_nfsservctl: return "nfsservctl";
#endif
#ifdef SYS_ustat
        case SYS_ustat: return "ustat";
#endif
#ifdef SYS_uselib
        case SYS_uselib: return "uselib";
#endif
#ifdef SYS_bdflush
        case SYS_bdflush: return "bdflush";
#endif
        default: return "unknown";
    }
}

// Emulate one trapped syscall. Args are present for future
// argument-aware emulation (e.g. a real close_range); the current
// policy only needs the number. Returns the value to put in the
// return register (a negative value is -errno, converted by the
// caller's libc wrapper into -1 + errno, exactly like a real
// failing syscall).
long emulate_syscall(long nr, long /*a1*/, long /*a2*/, long /*a3*/,
                     long /*a4*/, long /*a5*/, long /*a6*/) {
    switch (nr) {
#ifdef SYS_mount
        case SYS_mount:
#endif
#ifdef SYS_umount2
        case SYS_umount2:
#endif
#ifdef SYS_pivot_root
        case SYS_pivot_root:
#endif
#ifdef SYS_reboot
        case SYS_reboot:
#endif
#ifdef SYS_swapon
        case SYS_swapon:
#endif
#ifdef SYS_swapoff
        case SYS_swapoff:
#endif
#ifdef SYS_mknod
        case SYS_mknod:
#endif
#ifdef SYS_mknodat
        case SYS_mknodat:
#endif
#ifdef SYS_setns
        case SYS_setns:
#endif
#ifdef SYS_unshare
        case SYS_unshare:
#endif
#ifdef SYS_sethostname
        case SYS_sethostname:
#endif
#ifdef SYS_setdomainname
        case SYS_setdomainname:
#endif
#ifdef SYS_chroot
        case SYS_chroot:
#endif
#ifdef SYS_keyctl
        case SYS_keyctl:
#endif
#ifdef SYS_close_range
        case SYS_close_range:  // faked: fds are NOT actually closed (see header)
#endif
            return 0;
#ifdef SYS_add_key
        case SYS_add_key:
#endif
#ifdef SYS_request_key
        case SYS_request_key:
#endif
            return 1;  // fake key serial
        default:
            return -ENOSYS;
    }
}

// Append one line to the trap log file with raw syscalls only
// (async-signal-safe; no libc stdio, no PLT that could re-enter a
// hook — the child may be running with guest GOTs at this point).
void trap_log_append(const char* line, size_t len) {
    if (g_trap_log_path.empty() || len == 0) return;
    int fd = (int)::syscall(SYS_openat, AT_FDCWD, g_trap_log_path.c_str(),
                            O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::syscall(SYS_write, fd, line + off, len - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    ::syscall(SYS_close, fd);
}

void sigsys_handler(int sig, siginfo_t* info, void* uctx) {
    (void)sig;
    if (!info || info->si_code != SYS_SECCOMP) {
        // Not a seccomp trap (e.g. someone kill()ed us with SIGSYS):
        // do not swallow it — restore the default disposition and
        // re-raise so the process dies with SIGSYS as intended.
        ::signal(SIGSYS, SIG_DFL);
        ::raise(SIGSYS);
        ::_exit(128 + SIGSYS);
        return;
    }
    auto* uc = static_cast<ucontext_t*>(uctx);
    long nr = 0;
    uintptr_t pc = 0;
    long a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0, a6 = 0;
#if defined(__aarch64__)
    nr = info->si_syscall ? (long)info->si_syscall : (long)uc->uc_mcontext.regs[8];
    pc = (uintptr_t)uc->uc_mcontext.pc;
    a1 = (long)uc->uc_mcontext.regs[0];
    a2 = (long)uc->uc_mcontext.regs[1];
    a3 = (long)uc->uc_mcontext.regs[2];
    a4 = (long)uc->uc_mcontext.regs[3];
    a5 = (long)uc->uc_mcontext.regs[4];
    a6 = (long)uc->uc_mcontext.regs[5];
#elif defined(__x86_64__)
    nr = info->si_syscall ? (long)info->si_syscall : (long)uc->uc_mcontext.gregs[REG_RAX];
    pc = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
    a1 = (long)uc->uc_mcontext.gregs[REG_RDI];
    a2 = (long)uc->uc_mcontext.gregs[REG_RSI];
    a3 = (long)uc->uc_mcontext.gregs[REG_RDX];
    a4 = (long)uc->uc_mcontext.gregs[REG_R10];
    a5 = (long)uc->uc_mcontext.gregs[REG_R8];
    a6 = (long)uc->uc_mcontext.gregs[REG_R9];
#else
    (void)uc;
    (void)nr;
    (void)pc;
#endif
    const long ret = emulate_syscall(nr, a1, a2, a3, a4, a5, a6);

    // Log with the HOST thread pointer (host libc's TLS), then hand
    // the guest's back before resuming guest code.
    uintptr_t guest_tp = 0;
    if (g_host_tp != 0) {
        guest_tp = read_thread_pointer();
        write_thread_pointer(g_host_tp);
    }
    char buf[256];
    int n = std::snprintf(buf, sizeof(buf),
                          "[syscall-trap] nr=%ld (%s) pc=0x%lx ret=%ld\n",
                          nr, syscall_name(nr), (unsigned long)pc, ret);
    if (n > 0) {
        log_msg(LOG_INFO, "%s", buf);
        trap_log_append(buf, (size_t)n);
    }
    if (g_host_tp != 0) write_thread_pointer(guest_tp);

    // Resume with the emulated return value in the return register.
    // NOTE: the PC is left exactly as the kernel delivered it. The
    // kernel already advances the saved PC past the trapping svc /
    // syscall instruction before delivering SIGSYS — verified on
    // x86-64 (the ucontext RIP points at the cmp after the syscall,
    // not at the syscall itself; advancing it again skips that
    // instruction and the process dies with SIGILL), and the arm64
    // precedents (Bun's and VSCodroid's seccomp shims) likewise just
    // set x0 and return. Advancing the PC here would skip one guest
    // instruction; not advancing it would re-execute the svc forever.
#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = (uint64_t)ret;
#elif defined(__x86_64__)
    uc->uc_mcontext.gregs[REG_RAX] = ret;
#endif
}

}  // namespace

void set_syscall_trap_log_path(const std::string& path) { g_trap_log_path = path; }
std::string syscall_trap_log_path() { return g_trap_log_path; }

bool install_syscall_trap_handler() {
    struct sigaction sa {};
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags = SA_SIGINFO;
    ::sigemptyset(&sa.sa_mask);
    if (::sigaction(SIGSYS, &sa, nullptr) != 0) {
        log_msg(LOG_ERROR, "syscall trap: sigaction(SIGSYS) failed: %s",
                std::strerror(errno));
        return false;
    }
    // Marker line: proves the handler was actually installed in this
    // (child) process. The JNI layer reads the trap log back, so the
    // phone's debug log shows whether the handler was present at all —
    // the 2026-12-08 phone test had no [traps: ...] suffix at all,
    // which is how we know the handler never logged a call there.
    trap_log_append("installed\n", 10);
    log_msg(LOG_INFO, "syscall trap: SIGSYS handler installed");
    return true;
}

}  // namespace openphone::guest
