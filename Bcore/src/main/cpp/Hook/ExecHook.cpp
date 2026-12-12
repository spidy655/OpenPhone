#include "ExecHook.h"
#include "IO.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <unwind.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/*
 * See ExecHook.h. Hooks are installed in every guest process (from
 * nativeHook(), alongside the other IO hooks). The hook bodies are
 * deliberately minimal — translate the path, call the original — and
 * run in the forked child for Runtime.exec, where the parent's hook
 * is already in memory.
 */

typedef int (*execve_fn)(const char *, char *const *, char *const *);
typedef int (*execv_fn)(const char *, char *const *);
typedef int (*execvp_fn)(const char *, char *const *);
typedef int (*posix_spawn_fn)(pid_t *, const char *,
                              const posix_spawn_file_actions_t *,
                              const posix_spawnattr_t *,
                              char *const *, char *const *);

typedef int (*execvpe_fn)(const char *, char *const *, char *const *);
typedef int (*fexecve_fn)(int, char *const *, char *const *);
typedef uid_t (*uid_fn)(void);

static execve_fn orig_execve = nullptr;
static execvpe_fn orig_execvpe = nullptr;
static fexecve_fn orig_fexecve = nullptr;
static uid_fn orig_getuid = nullptr;
static uid_fn orig_geteuid = nullptr;
static uid_fn orig_getgid = nullptr;
static uid_fn orig_getegid = nullptr;
static execv_fn orig_execv = nullptr;
static execvp_fn orig_execvp = nullptr;
static posix_spawn_fn orig_posix_spawn = nullptr;
static posix_spawn_fn orig_posix_spawnp = nullptr;


/* [ROOT] exec logging to the exported debug log. open/write only, no
 * malloc, safe in a forked child. Only root-relevant execs are logged
 * (su/busybox/sh or any translated path) to keep the log readable. */
static void root_log_exec(const char *what, const char *orig,
                          const char *real, long result) {
    const char *logp = getenv("OPENPHONE_DEBUG_LOG");
    if (!logp || !logp[0]) return;
    const char *verbose = getenv("OPENPHONE_VERBOSE");
    bool verboseOn = !verbose || strcmp(verbose, "0") != 0;
    bool interesting = verboseOn || (real != orig) ||
        (orig && (strstr(orig, "su") || strstr(orig, "busybox") ||
                  strstr(orig, "/sh")));
    if (!interesting) return;
    int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    char buf[2048];
    /* No localtime_r/strftime: both take libc locks, and this can run
     * in the forked child of Runtime.exec in a multithreaded guest
     * process — the child then deadlocks instead of returning ENOENT
     * to the app (which is what made su look like a hang). */
    struct timespec tp;
    clock_gettime(CLOCK_REALTIME, &tp);
    char ts[64];
    snprintf(ts, sizeof(ts), "%ld", (long) tp.tv_sec);
    int n = snprintf(buf, sizeof(buf),
                     "%s.%03ld [ROOT] exec %s pkg=%s orig=%s translated=%s result=%ld errno=%d\n",
                     ts, tp.tv_nsec / 1000000, what,
                     getenv("OPENPHONE_GUEST_PKG") ?: "?",
                     orig ?: "(null)", real ?: "(null)", result, errno);
    if (n > 0) {
        ssize_t ignored = write(fd, buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf));
        (void)ignored;
    }
    close(fd);
}

static int new_execve(const char *path, char *const argv[], char *const envp[]) {
    const char *real = IO::redirectExecPath(path);
    int ret = orig_execve ? orig_execve(real, argv, envp)
                          : (int)syscall(SYS_execve, real, argv, envp);
    root_log_exec("execve", path, real, ret);
    return ret;
}

static int new_execv(const char *path, char *const argv[]) {
    const char *real = IO::redirectExecPath(path);
    int ret = orig_execv ? orig_execv(real, argv)
                         : (int)syscall(SYS_execve, real, argv, environ);
    root_log_exec("execv", path, real, ret);
    return ret;
}

static int new_execvp(const char *file, char *const argv[]) {
    const char *real = IO::redirectExecPath(file);
    int ret;
    if (real != file && orig_execv) {
        ret = orig_execv(real, argv);
    } else if (orig_execvp) {
        ret = orig_execvp(file, argv);
    } else {
        ret = (int)syscall(SYS_execve, real, argv, environ);
    }
    root_log_exec("execvp", file, real, ret);
    return ret;
}

static int new_execvpe(const char *file, char *const argv[], char *const envp[]) {
    const char *real = IO::redirectExecPath(file);
    int ret;
    if (real != file && orig_execve) {
        ret = orig_execve(real, argv, envp);
    } else if (orig_execvpe) {
        ret = orig_execvpe(file, argv, envp);
    } else {
        ret = (int)syscall(SYS_execve, real, argv, envp);
    }
    root_log_exec("execvpe", file, real, ret);
    return ret;
}

static int new_fexecve(int fd, char *const argv[], char *const envp[]) {
    int ret = orig_fexecve ? orig_fexecve(fd, argv, envp) : (errno = ENOSYS, -1);
    root_log_exec("fexecve", "(fd)", "(fd)", ret);
    return ret;
}

/* Virtual root: native root checkers (libsu, RootBeer, MT Manager)
 * call getuid()/geteuid() and bail out when it is not 0. Only faked
 * for guest apps that have root switched on. */
static bool guest_root_on() {
    const char *v = getenv("OPENPHONE_GUEST_ROOT");
    return v && strcmp(v, "1") == 0;
}

static uid_t new_getuid(void) { return guest_root_on() ? 0 : (orig_getuid ? orig_getuid() : 0); }
static uid_t new_geteuid(void) { return guest_root_on() ? 0 : (orig_geteuid ? orig_geteuid() : 0); }
static uid_t new_getgid(void) { return guest_root_on() ? 0 : (orig_getgid ? orig_getgid() : 0); }
static uid_t new_getegid(void) { return guest_root_on() ? 0 : (orig_getegid ? orig_getegid() : 0); }

static int new_posix_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    const char *real = IO::redirectExecPath(path);
    int ret = orig_posix_spawn
                  ? orig_posix_spawn(pid, real, actions, attr, argv, envp)
                  : ENOSYS;
    root_log_exec("posix_spawn", path, real, ret);
    return ret;
}

static int new_posix_spawnp(pid_t *pid, const char *file,
                            const posix_spawn_file_actions_t *actions,
                            const posix_spawnattr_t *attr,
                            char *const argv[], char *const envp[]) {
    const char *real = IO::redirectExecPath(file);
    int ret;
    if (real != file && orig_posix_spawn) {
        ret = orig_posix_spawn(pid, real, actions, attr, argv, envp);
    } else if (orig_posix_spawnp) {
        ret = orig_posix_spawnp(pid, file, actions, attr, argv, envp);
    } else {
        ret = ENOSYS;
    }
    root_log_exec("posix_spawnp", file, real, ret);
    return ret;
}


/* [GUEST_EXIT] logging: some guest apps (MT Manager) die silently on
 * launch — no Java crash, process just vanishes, root off or on.
 * Hook libc exit/_exit/abort in EVERY guest process and record who
 * called it, so the next log shows whether the app exited itself
 * (anti-virtualisation self-kill) and from where. Logging only; the
 * original is always called. */
typedef void (*exit_fn)(int);
typedef void (*abort_fn)(void);
static exit_fn orig_exit = nullptr;
static exit_fn orig__exit = nullptr;
static abort_fn orig_abort = nullptr;

static void guest_exit_log(const char *what, long code, void *caller) {
    const char *logp = getenv("OPENPHONE_DEBUG_LOG");
    if (!logp || !logp[0]) return;
    int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    char buf[1024];
    /* No localtime_r/strftime: both take libc locks, and this can run
     * in the forked child of Runtime.exec in a multithreaded guest
     * process — the child then deadlocks instead of returning ENOENT
     * to the app (which is what made su look like a hang). */
    struct timespec tp;
    clock_gettime(CLOCK_REALTIME, &tp);
    char ts[64];
    snprintf(ts, sizeof(ts), "%ld", (long) tp.tv_sec);
    /* Resolve the caller to library+offset (MT Manager aborts itself
     * ~2s after launch, root off; a raw address names nothing). */
    Dl_info info;
    const char *lib = "?";
    const char *sym = "?";
    long offset = 0;
    if (caller && dladdr(caller, &info)) {
        if (info.dli_fname) lib = info.dli_fname;
        if (info.dli_sname) sym = info.dli_sname;
        if (info.dli_fbase)
            offset = (long) ((char *) caller - (char *) info.dli_fbase);
    }
    int n = snprintf(buf, sizeof(buf),
                     "%s.%03ld [GUEST_EXIT] pkg=%s via=%s code=%ld caller=%p callerLib=%s callerOffset=0x%lx callerSym=%s pid=%d\n",
                     ts, tp.tv_nsec / 1000000,
                     getenv("OPENPHONE_GUEST_PKG") ?: "?",
                     what, code, caller, lib, offset, sym, (int)getpid());
    if (n > 0) {
        ssize_t ignored = write(fd, buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf));
        (void)ignored;
    }
    close(fd);
}

static void new_exit(int code) {
    guest_exit_log("exit", code, __builtin_return_address(0));
    if (orig_exit) orig_exit(code);
    syscall(SYS_exit_group, code);
}

static void new__exit(int code) {
    guest_exit_log("_exit", code, __builtin_return_address(0));
    if (orig__exit) orig__exit(code);
    syscall(SYS_exit_group, code);
}

static void new_abort(void) {
    guest_exit_log("abort", 0, __builtin_return_address(0));
    if (orig_abort) orig_abort();
    syscall(SYS_exit_group, 134);
}

/* Verbose guest diagnostics (user request 2026-12-12): capture what
 * the guest process itself logs and why it dies. MT Manager aborts
 * via ART Runtime::Abort — the reason goes to __android_log and
 * android_set_abort_message, neither of which reached our log. */
static bool verbose_on() {
    const char *v = getenv("OPENPHONE_VERBOSE");
    return !v || strcmp(v, "0") != 0;
}

static void guest_log_line(const char *tag, const char *msg) {
    const char *logp = getenv("OPENPHONE_DEBUG_LOG");
    if (!logp || !logp[0]) return;
    int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    char buf[2048];
    /* No localtime_r/strftime: both take libc locks, and this can run
     * in the forked child of Runtime.exec in a multithreaded guest
     * process — the child then deadlocks instead of returning ENOENT
     * to the app (which is what made su look like a hang). */
    struct timespec tp;
    clock_gettime(CLOCK_REALTIME, &tp);
    char ts[64];
    snprintf(ts, sizeof(ts), "%ld", (long) tp.tv_sec);
    int n = snprintf(buf, sizeof(buf), "%s.%03ld [%s] pkg=%s pid=%d %s\n",
                     ts, tp.tv_nsec / 1000000, tag,
                     getenv("OPENPHONE_GUEST_PKG") ?: "?", (int)getpid(),
                     msg ?: "");
    if (n > 0) {
        ssize_t ignored = write(fd, buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf));
        (void)ignored;
    }
    close(fd);
}

typedef int (*android_log_print_fn)(int, const char *, const char *, ...);
typedef int (*android_log_vprint_fn)(int, const char *, const char *, va_list);
typedef int (*android_log_write_fn)(int, const char *, const char *);
typedef void (*set_abort_message_fn)(const char *);
static android_log_print_fn orig_android_log_print = nullptr;
static android_log_vprint_fn orig_android_log_vprint = nullptr;
static android_log_write_fn orig_android_log_write = nullptr;
static set_abort_message_fn orig_set_abort_message = nullptr;

static void log_android(int prio, const char *tag, const char *text) {
    if (!verbose_on()) return;
    if (tag && (strstr(tag, "OpenPhone") || strstr(tag, "GuestRoot"))) return;
    char msg[1600];
    /* Flatten newlines so one log call = one log line. */
    char flat[1200];
    snprintf(flat, sizeof(flat), "%s", text ?: "");
    for (char *c = flat; *c; c++) if (*c == '\n' || *c == '\r') *c = ' ';
    snprintf(msg, sizeof(msg), "prio=%d tag=%s msg=%s", prio, tag ?: "?", flat);
    guest_log_line("GUEST_LOG", msg);
}

static int new_android_log_vprint(int prio, const char *tag,
                                  const char *fmt, va_list ap) {
    char text[1200];
    va_list copy;
    va_copy(copy, ap);
    vsnprintf(text, sizeof(text), fmt ?: "", copy);
    va_end(copy);
    log_android(prio, tag, text);
    return orig_android_log_vprint ? orig_android_log_vprint(prio, tag, fmt, ap) : 0;
}

static int new_android_log_print(int prio, const char *tag,
                                 const char *fmt, ...) {
    char text[1200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt ?: "", ap);
    va_end(ap);
    log_android(prio, tag, text);
    va_start(ap, fmt);
    int ret = orig_android_log_vprint
                  ? orig_android_log_vprint(prio, tag, fmt, ap) : 0;
    va_end(ap);
    return ret;
}

static int new_android_log_write(int prio, const char *tag, const char *text) {
    log_android(prio, tag, text);
    return orig_android_log_write ? orig_android_log_write(prio, tag, text) : 0;
}

static void new_set_abort_message(const char *msg) {
    char buf[1400];
    snprintf(buf, sizeof(buf), "abort-message=%s", msg ?: "(null)");
    guest_log_line("GUEST_ABORT", buf);
    if (orig_set_abort_message) orig_set_abort_message(msg);
}

struct BtState { void *frames[24]; int count; };
static _Unwind_Reason_Code bt_cb(struct _Unwind_Context *ctx, void *arg) {
    BtState *st = (BtState *)arg;
    if (st->count >= 24) return _URC_END_OF_STACK;
    st->frames[st->count++] = (void *)_Unwind_GetIP(ctx);
    return _URC_NO_REASON;
}

static void guest_signal_handler(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    char msg[512];
    snprintf(msg, sizeof(msg),
             "signal=%d faultAddr=%p code=%d", sig,
             info ? info->si_addr : nullptr, info ? info->si_code : 0);
    guest_log_line("GUEST_EXIT", msg);
    BtState st = {{nullptr}, 0};
    _Unwind_Backtrace(bt_cb, &st);
    for (int i = 0; i < st.count; i++) {
        Dl_info di;
        const char *lib = "?", *sym = "?";
        long off = 0;
        if (st.frames[i] && dladdr(st.frames[i], &di)) {
            if (di.dli_fname) lib = di.dli_fname;
            if (di.dli_sname) sym = di.dli_sname;
            if (di.dli_fbase) off = (long)((char *)st.frames[i] - (char *)di.dli_fbase);
        }
        char frame[1024];
        snprintf(frame, sizeof(frame), "frame=%d addr=%p lib=%s offset=0x%lx sym=%s",
                 i, st.frames[i], lib, off, sym);
        guest_log_line("GUEST_EXIT", frame);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

/* Some guests end themselves with kill(getpid(), SIGKILL) instead of
 * exit(): nothing was logged for those. */
typedef int (*kill_fn)(pid_t, int);
typedef int (*tgkill_fn)(pid_t, pid_t, int);
static kill_fn orig_kill = nullptr;
static tgkill_fn orig_tgkill = nullptr;

static void log_self_kill(const char *what, long pid, int sig) {
    char msg[256];
    snprintf(msg, sizeof(msg), "%s pid=%ld sig=%d self=%d", what, pid, sig,
             (int) (pid == 0 || pid == (long) getpid()));
    guest_log_line("GUEST_KILL", msg);
    BtState st = {{nullptr}, 0};
    _Unwind_Backtrace(bt_cb, &st);
    for (int i = 0; i < st.count && i < 12; i++) {
        Dl_info di;
        const char *lib = "?", *sym = "?";
        long off = 0;
        if (st.frames[i] && dladdr(st.frames[i], &di)) {
            if (di.dli_fname) lib = di.dli_fname;
            if (di.dli_sname) sym = di.dli_sname;
            if (di.dli_fbase) off = (long) ((char *) st.frames[i] - (char *) di.dli_fbase);
        }
        char frame[512];
        snprintf(frame, sizeof(frame), "frame=%d lib=%s offset=0x%lx sym=%s",
                 i, lib, off, sym);
        guest_log_line("GUEST_KILL", frame);
    }
}

static int new_kill(pid_t pid, int sig) {
    if (sig == SIGKILL || sig == SIGTERM) {
        log_self_kill("kill", (long) pid, sig);
    }
    return orig_kill ? orig_kill(pid, sig) : -1;
}

static int new_tgkill(pid_t tgid, pid_t tid, int sig) {
    if (sig == SIGKILL || sig == SIGTERM) {
        log_self_kill("tgkill", (long) tid, sig);
    }
    return orig_tgkill ? orig_tgkill(tgid, tid, sig) : -1;
}

static void hook_one(void *handle, const char *name, void *replacement,
                     void **original) {
    void *target = xdl_sym(handle, name, nullptr);
    if (!target) {
        ALOGE("ExecHook: %s not found in libc", name);
        return;
    }
    if (DobbyHook(target, replacement, original) == 0) {
        ALOGD("ExecHook: hooked %s", name);
    } else {
        ALOGE("ExecHook: DobbyHook failed for %s", name);
    }
}

void ExecHook::init(JNIEnv *env) {
    (void) env;
    /* Separate guards: a process that first bound root-off and is
     * re-bound with root on must still get the exec + uid hooks. */
    static bool exitHooksInstalled = false;
    static bool execHooksInstalled = false;
    static bool uidHooksInstalled = false;

    const char *root = getenv("OPENPHONE_GUEST_ROOT");
    bool rootOn = root && strcmp(root, "1") == 0;

    void *handle = xdl_open("libc.so", XDL_DEFAULT);
    if (!handle) {
        ALOGE("ExecHook: cannot open libc.so");
        return;
    }

    if (!exitHooksInstalled) {
        exitHooksInstalled = true;
        /* Exit logging for every guest process (see guest_exit_log). */
        hook_one(handle, "exit", (void *) new_exit, (void **) &orig_exit);
        hook_one(handle, "_exit", (void *) new__exit, (void **) &orig__exit);
        hook_one(handle, "abort", (void *) new_abort, (void **) &orig_abort);
        hook_one(handle, "kill", (void *) new_kill, (void **) &orig_kill);
        hook_one(handle, "tgkill", (void *) new_tgkill, (void **) &orig_tgkill);
        hook_one(handle, "android_set_abort_message",
                 (void *) new_set_abort_message,
                 (void **) &orig_set_abort_message);
        if (verbose_on()) {
            void *logHandle = xdl_open("liblog.so", XDL_DEFAULT);
            if (logHandle) {
                hook_one(logHandle, "__android_log_print",
                         (void *) new_android_log_print,
                         (void **) &orig_android_log_print);
                hook_one(logHandle, "__android_log_vprint",
                         (void *) new_android_log_vprint,
                         (void **) &orig_android_log_vprint);
                hook_one(logHandle, "__android_log_write",
                         (void *) new_android_log_write,
                         (void **) &orig_android_log_write);
                xdl_close(logHandle);
            }
            struct sigaction sa;
            memset(&sa, 0, sizeof(sa));
            sa.sa_sigaction = guest_signal_handler;
            sa.sa_flags = SA_SIGINFO;
            sigemptyset(&sa.sa_mask);
            const int sigs[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE};
            for (int sig : sigs) sigaction(sig, &sa, nullptr);
            guest_log_line("VERBOSE",
                           "guest diagnostics on: android-log + abort-message + signals");
        }
    }

    /* Exec hooks only for root-enabled guests, as before: with them
     * installed in every guest process, apps that were fine without
     * translation started dying during bind. Root-off guests keep the
     * original behaviour (no exec hook at all). */
    if (rootOn && !execHooksInstalled) {
        execHooksInstalled = true;
        ALOGD("ExecHook: installing exec hooks (guest root %s)", rootOn ? "on" : "off");
        hook_one(handle, "execve", (void *) new_execve, (void **) &orig_execve);
        hook_one(handle, "execv", (void *) new_execv, (void **) &orig_execv);
        hook_one(handle, "execvp", (void *) new_execvp, (void **) &orig_execvp);
        hook_one(handle, "execvpe", (void *) new_execvpe, (void **) &orig_execvpe);
        hook_one(handle, "fexecve", (void *) new_fexecve, (void **) &orig_fexecve);
        hook_one(handle, "posix_spawn", (void *) new_posix_spawn,
                 (void **) &orig_posix_spawn);
        hook_one(handle, "posix_spawnp", (void *) new_posix_spawnp,
                 (void **) &orig_posix_spawnp);
    }

    guest_log_line("EXEC_HOOK", rootOn
            ? "exec hooks installed (guest root on)"
            : "exec hooks not installed (guest root off)");

    /* Virtual root: native root checkers (libsu, RootBeer, MT Manager)
     * call getuid()/geteuid() and bail out when it is not 0. */
    if (rootOn && !uidHooksInstalled) {
        uidHooksInstalled = true;
        hook_one(handle, "getuid", (void *) new_getuid, (void **) &orig_getuid);
        hook_one(handle, "geteuid", (void *) new_geteuid, (void **) &orig_geteuid);
        hook_one(handle, "getgid", (void *) new_getgid, (void **) &orig_getgid);
        hook_one(handle, "getegid", (void *) new_getegid, (void **) &orig_getegid);
        guest_log_line("EXEC_HOOK", "uid/gid hooks installed (virtual root)");
    }

    xdl_close(handle);
}
