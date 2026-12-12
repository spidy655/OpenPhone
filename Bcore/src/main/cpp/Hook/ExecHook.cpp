#include "ExecHook.h"
#include "IO.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"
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
    if (!root || strcmp(root, "1") != 0) {
        ALOGD("ExecHook: skipped (guest root off)");
        return;
    }
    ALOGD("ExecHook: installing (guest root on)");
    void *handle = xdl_open("libc.so", XDL_DEFAULT);
    if (!handle) {
        ALOGE("ExecHook: cannot open libc.so");
        return;
    }
    hook_one(handle, "execve", (void *) new_execve, (void **) &orig_execve);
    hook_one(handle, "execv", (void *) new_execv, (void **) &orig_execv);
    hook_one(handle, "execvp", (void *) new_execvp, (void **) &orig_execvp);
    hook_one(handle, "posix_spawn", (void *) new_posix_spawn,
             (void **) &orig_posix_spawn);
    hook_one(handle, "posix_spawnp", (void *) new_posix_spawnp,
             (void **) &orig_posix_spawnp);
    xdl_close(handle);
}
