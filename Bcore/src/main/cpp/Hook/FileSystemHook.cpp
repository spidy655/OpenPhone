/*
 * OpenPhone: native file-system hooks.
 *
 * Until now this file only RESOLVED libc symbols and never installed a
 * single hook, so every native root probe (access("/system/xbin/su"),
 * stat, open, readlink, opendir) hit the real host filesystem while the
 * Java side (UnixFileSystemHook -> IOCore.redirectPath) answered from
 * the virtual tree. Apps therefore saw an inconsistent environment:
 * File.exists() said "su is there", native access() said "no root", and
 * root-aware apps never even tried to call su.
 *
 * The hooks below translate the path through IO::redirectPathBuf() and
 * call the original function. No malloc, no logging in the hot path.
 */

#include "FileSystemHook.h"
#include "IO.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdarg.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <errno.h>
#include <unistd.h>
#include <time.h>

typedef int (*open_fn)(const char *, int, ...);
typedef int (*openat_fn)(int, const char *, int, ...);
typedef int (*access_fn)(const char *, int);
typedef int (*faccessat_fn)(int, const char *, int, int);
typedef int (*stat_fn)(const char *, struct stat *);
typedef int (*fstatat_fn)(int, const char *, struct stat *, int);
typedef ssize_t (*readlink_fn)(const char *, char *, size_t);
typedef ssize_t (*readlinkat_fn)(int, const char *, char *, size_t);
typedef DIR *(*opendir_fn)(const char *);

static open_fn orig_open = nullptr;
static open_fn orig_open64 = nullptr;
static openat_fn orig_openat = nullptr;
static openat_fn orig_openat64 = nullptr;
static access_fn orig_access = nullptr;
static faccessat_fn orig_faccessat = nullptr;
static stat_fn orig_stat = nullptr;
static stat_fn orig_lstat = nullptr;
static fstatat_fn orig_fstatat = nullptr;
static readlink_fn orig_readlink = nullptr;
static readlinkat_fn orig_readlinkat = nullptr;
static opendir_fn orig_opendir = nullptr;

#define PATH_BUF 4096

/* Minimal file logger for the exported debug log (same file the UI
 * exports). open/write/close only — no malloc, no locks. */
static void fs_log(const char *tag, const char *msg) {
    const char *logp = getenv("OPENPHONE_DEBUG_LOG");
    if (!logp || !logp[0]) return;
    /* Never go through the hooked open(): this logger is called from
     * inside the hooks. */
    static thread_local bool inLog = false;
    if (inLog) return;
    inLog = true;
    int fd = orig_open ? orig_open(logp, O_WRONLY | O_CREAT | O_APPEND, 0600)
                       : open(logp, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        inLog = false;
        return;
    }
    char buf[1024];
    struct timespec tp;
    clock_gettime(CLOCK_REALTIME, &tp);
    int n = snprintf(buf, sizeof(buf), "%ld.%03ld [%s] pkg=%s pid=%d %s\n",
                     (long) tp.tv_sec, tp.tv_nsec / 1000000, tag,
                     getenv("OPENPHONE_GUEST_PKG") ?: "?", (int) getpid(),
                     msg ?: "");
    if (n > 0) {
        ssize_t ignored = write(fd, buf, n < (int) sizeof(buf) ? n : (int) sizeof(buf));
        (void) ignored;
    }
    close(fd);
    inLog = false;
}

static bool fs_verbose() {
    const char *v = getenv("OPENPHONE_VERBOSE");
    return v == nullptr || strcmp(v, "0") != 0;
}

static int g_translated = 0;

static inline const char *tr(const char *path, char *buf) {
    const char *real = IO::redirectPathBufNarrow(path, buf, PATH_BUF);
    if (real != path) {
        g_translated++;
        if (fs_verbose()) {
            char msg[900];
            snprintf(msg, sizeof(msg), "translate #%d orig=%s real=%s",
                     g_translated, path, real);
            fs_log("FS_HOOK", msg);
        }
    }
    return real;
}

static int new_open(const char *pathname, int flags, ...) {
    char buf[PATH_BUF];
    const char *real = tr(pathname, buf);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    return orig_open(real, flags, mode);
}

static int new_open64(const char *pathname, int flags, ...) {
    char buf[PATH_BUF];
    const char *real = tr(pathname, buf);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    return orig_open64(real, flags, mode);
}

static int new_openat(int dirfd, const char *pathname, int flags, ...) {
    char buf[PATH_BUF];
    const char *real = tr(pathname, buf);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    return orig_openat(dirfd, real, flags, mode);
}

static int new_openat64(int dirfd, const char *pathname, int flags, ...) {
    char buf[PATH_BUF];
    const char *real = tr(pathname, buf);
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    return orig_openat64(dirfd, real, flags, mode);
}

static int new_access(const char *pathname, int mode) {
    char buf[PATH_BUF];
    return orig_access(tr(pathname, buf), mode);
}

static int new_faccessat(int dirfd, const char *pathname, int mode, int flags) {
    char buf[PATH_BUF];
    return orig_faccessat(dirfd, tr(pathname, buf), mode, flags);
}

static int new_stat(const char *pathname, struct stat *st) {
    char buf[PATH_BUF];
    return orig_stat(tr(pathname, buf), st);
}

static int new_lstat(const char *pathname, struct stat *st) {
    char buf[PATH_BUF];
    return orig_lstat(tr(pathname, buf), st);
}

static int new_fstatat(int dirfd, const char *pathname, struct stat *st, int flags) {
    char buf[PATH_BUF];
    return orig_fstatat(dirfd, tr(pathname, buf), st, flags);
}

static ssize_t new_readlink(const char *pathname, char *out, size_t len) {
    char buf[PATH_BUF];
    return orig_readlink(tr(pathname, buf), out, len);
}

static ssize_t new_readlinkat(int dirfd, const char *pathname, char *out, size_t len) {
    char buf[PATH_BUF];
    return orig_readlinkat(dirfd, tr(pathname, buf), out, len);
}

static DIR *new_opendir(const char *pathname) {
    char buf[PATH_BUF];
    return orig_opendir(tr(pathname, buf));
}

static void hook_sym(void *handle, const char *name, void *replacement, void **original) {
    char msg[256];
    void *target = xdl_sym(handle, name, nullptr);
    if (target == nullptr) {
        ALOGD("FileSystemHook: %s not found in libc", name);
        snprintf(msg, sizeof(msg), "install %s FAILED reason=symbol-not-found", name);
        fs_log("FS_HOOK", msg);
        return;
    }
    if (DobbyHook(target, replacement, original) == 0) {
        ALOGD("FileSystemHook: hooked %s", name);
        snprintf(msg, sizeof(msg), "install %s ok", name);
        fs_log("FS_HOOK", msg);
    } else {
        ALOGE("FileSystemHook: DobbyHook failed for %s", name);
        snprintf(msg, sizeof(msg), "install %s FAILED reason=dobby", name);
        fs_log("FS_HOOK", msg);
    }
}

void FileSystemHook::init() {
    ALOGD("FileSystemHook: Initializing file system hooks");

    /* Kill switch: OPENPHONE_NATIVE_FS_HOOKS=0 disables the libc hooks
     * entirely (they are new and only needed for native root probes). */
    const char *enabled = getenv("OPENPHONE_NATIVE_FS_HOOKS");
    if (enabled == nullptr || strcmp(enabled, "1") != 0) {
        ALOGD("FileSystemHook: not installed (opt-in)");
        fs_log("FS_HOOK", "not installed (opt-in, set native-fs-hooks.conf to 1)");
        return;
    }

    void *handle = xdl_open("libc.so", XDL_DEFAULT);
    if (!handle) {
        ALOGE("FileSystemHook: Failed to open libc.so");
        return;
    }

    hook_sym(handle, "open", (void *) new_open, (void **) &orig_open);
    hook_sym(handle, "open64", (void *) new_open64, (void **) &orig_open64);
    hook_sym(handle, "openat", (void *) new_openat, (void **) &orig_openat);
    hook_sym(handle, "openat64", (void *) new_openat64, (void **) &orig_openat64);
    hook_sym(handle, "access", (void *) new_access, (void **) &orig_access);
    hook_sym(handle, "faccessat", (void *) new_faccessat, (void **) &orig_faccessat);
    hook_sym(handle, "stat", (void *) new_stat, (void **) &orig_stat);
    hook_sym(handle, "lstat", (void *) new_lstat, (void **) &orig_lstat);
    hook_sym(handle, "fstatat", (void *) new_fstatat, (void **) &orig_fstatat);
    hook_sym(handle, "readlink", (void *) new_readlink, (void **) &orig_readlink);
    hook_sym(handle, "readlinkat", (void *) new_readlinkat, (void **) &orig_readlinkat);
    hook_sym(handle, "opendir", (void *) new_opendir, (void **) &orig_opendir);

    xdl_close(handle);
    fs_log("FS_HOOK", "install complete (narrow translation: root artefacts, "
                      "guest lib paths, /proc snapshots)");
}
