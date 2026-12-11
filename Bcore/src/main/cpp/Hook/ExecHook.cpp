#include "ExecHook.h"
#include "IO.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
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

static int new_execve(const char *path, char *const argv[], char *const envp[]) {
    const char *real = IO::redirectExecPath(path);
    int ret = orig_execve(real, argv, envp);
    if (real != path) free((void *) real);
    return ret;
}

static int new_execv(const char *path, char *const argv[]) {
    const char *real = IO::redirectExecPath(path);
    int ret = orig_execv(real, argv);
    if (real != path) free((void *) real);
    return ret;
}

static int new_execvp(const char *file, char *const argv[]) {
    const char *real = IO::redirectExecPath(file);
    /* Translated paths are absolute, so execv semantics are right;
     * untranslated names keep the normal PATH search. */
    int ret = (real != file && orig_execv) ? orig_execv(real, argv)
                                           : orig_execvp(file, argv);
    if (real != file) free((void *) real);
    return ret;
}

static int new_posix_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    const char *real = IO::redirectExecPath(path);
    int ret = orig_posix_spawn(pid, real, actions, attr, argv, envp);
    if (real != path) free((void *) real);
    return ret;
}

static int new_posix_spawnp(pid_t *pid, const char *file,
                            const posix_spawn_file_actions_t *actions,
                            const posix_spawnattr_t *attr,
                            char *const argv[], char *const envp[]) {
    const char *real = IO::redirectExecPath(file);
    int ret = (real != file && orig_posix_spawn)
                  ? orig_posix_spawn(pid, real, actions, attr, argv, envp)
                  : orig_posix_spawnp(pid, file, actions, attr, argv, envp);
    if (real != file) free((void *) real);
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
