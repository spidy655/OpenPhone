#include "ExecHook.h"
#include "IO.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"
#include <dlfcn.h>
#include <errno.h>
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

static execve_fn orig_execve = nullptr;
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
    bool interesting = (real != orig) ||
        (orig && (strstr(orig, "su") || strstr(orig, "busybox") ||
                  strstr(orig, "/sh")));
    if (!interesting) return;
    int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    char buf[2048];
    struct timespec tp;
    clock_gettime(CLOCK_REALTIME, &tp);
    struct tm tmv;
    localtime_r(&tp.tv_sec, &tmv);
    char ts[64];
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tmv);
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
    struct timespec tp;
    clock_gettime(CLOCK_REALTIME, &tp);
    struct tm tmv;
    localtime_r(&tp.tv_sec, &tmv);
    char ts[64];
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tmv);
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
    static bool installed = false;
    if (installed) return;
    installed = true;
    /* Only root-enabled guest apps need exec translation (su paths).
     * Root-off apps get NO exec hook at all: /system/xbin/su does not
     * exist on the host, so exec fails naturally like an unrooted
     * phone, and heavily-native apps (MT Manager) are not exposed to
     * Dobby exec hooks they do not need. IOCore sets
     * OPENPHONE_GUEST_ROOT before NativeCore.enableIO(). */
    const char *root = getenv("OPENPHONE_GUEST_ROOT");
    bool rootOn = root && strcmp(root, "1") == 0;
    void *handle = xdl_open("libc.so", XDL_DEFAULT);
    if (!handle) {
        ALOGE("ExecHook: cannot open libc.so");
        return;
    }
    /* Exit logging for every guest process (see guest_exit_log). */
    hook_one(handle, "exit", (void *) new_exit, (void **) &orig_exit);
    hook_one(handle, "_exit", (void *) new__exit, (void **) &orig__exit);
    hook_one(handle, "abort", (void *) new_abort, (void **) &orig_abort);
    if (!rootOn) {
        ALOGD("ExecHook: exec hooks skipped (guest root off)");
        xdl_close(handle);
        return;
    }
    ALOGD("ExecHook: installing exec hooks (guest root on)");
    hook_one(handle, "execve", (void *) new_execve, (void **) &orig_execve);
    hook_one(handle, "execv", (void *) new_execv, (void **) &orig_execv);
    hook_one(handle, "execvp", (void *) new_execvp, (void **) &orig_execvp);
    hook_one(handle, "posix_spawn", (void *) new_posix_spawn,
             (void **) &orig_posix_spawn);
    hook_one(handle, "posix_spawnp", (void *) new_posix_spawnp,
             (void **) &orig_posix_spawnp);
    xdl_close(handle);
}
