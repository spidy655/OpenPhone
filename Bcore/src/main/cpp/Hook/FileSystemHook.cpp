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
#include <string>
#include <errno.h>
#include <unistd.h>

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

static inline const char *tr(const char *path, char *buf) {
    return IO::redirectPathBuf(path, buf, PATH_BUF);
}

/*
 * /proc/self/{maps,status} rules point at a sanitised copy inside the
 * virtual root. A copy written once at bind time is stale: the guest
 * Application and its own native libs load afterwards, so a native
 * anti-virtualisation check (MT Manager's libmtprotect) would still see
 * the host package and abort. Regenerate the copy from the live file on
 * every open so the sanitised view always matches the real process.
 */
static bool isProcSnapshot(const char *path) {
    if (path == nullptr) return false;
    size_t len = strlen(path);
    if (len >= 4 && strcmp(path + len - 4, "maps") == 0) return true;
    if (len >= 6 && strcmp(path + len - 6, "status") == 0) return true;
    return false;
}

static void refresh_proc_snapshot(const char *realPath, const char *snapshotPath) {
    const char *hostPkg = getenv("OPENPHONE_HOST_PKG");
    const char *guestPkg = getenv("OPENPHONE_GUEST_PKG");
    if (!hostPkg || !hostPkg[0] || !guestPkg || !guestPkg[0]) return;
    if (orig_open == nullptr) return;

    int in = orig_open(realPath, O_RDONLY);
    if (in < 0) return;
    std::string content;
    char chunk[8192];
    ssize_t n;
    while ((n = read(in, chunk, sizeof(chunk))) > 0) content.append(chunk, (size_t) n);
    close(in);

    const std::string host(hostPkg), guest(guestPkg), blackbox("/blackbox/"), data("/data/");
    size_t pos;
    while ((pos = content.find(host)) != std::string::npos) content.replace(pos, host.size(), guest);
    while ((pos = content.find(blackbox)) != std::string::npos) content.replace(pos, blackbox.size(), data);

    int out = orig_open(snapshotPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out < 0) return;
    ssize_t ignored = write(out, content.data(), content.size());
    (void) ignored;
    close(out);
}

static const char *tr_snapshot(const char *path, char *buf) {
    const char *real = tr(path, buf);
    if (real != path && isProcSnapshot(path)) {
        refresh_proc_snapshot(path, real);
    }
    return real;
}

static int new_open(const char *pathname, int flags, ...) {
    char buf[PATH_BUF];
    const char *real = tr_snapshot(pathname, buf);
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
    const char *real = tr_snapshot(pathname, buf);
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
    const char *real = tr_snapshot(pathname, buf);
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
    const char *real = tr_snapshot(pathname, buf);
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
    void *target = xdl_sym(handle, name, nullptr);
    if (target == nullptr) {
        ALOGD("FileSystemHook: %s not found in libc", name);
        return;
    }
    if (DobbyHook(target, replacement, original) == 0) {
        ALOGD("FileSystemHook: hooked %s", name);
    } else {
        ALOGE("FileSystemHook: DobbyHook failed for %s", name);
    }
}

void FileSystemHook::init() {
    ALOGD("FileSystemHook: Initializing file system hooks");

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
}
