// OpenPhone Phase 2 (M2.2, part A) — syscall interposition for the guest.
//
// Approach (a) from the M2.2 plan: PLT/GOT hooks in the loaded guest
// images, installed after relocations are applied. See the "Approach
// decision" section in docs/PHASE2-M2.2.md for the full justification
// (why not seccomp-bpf or ptrace on an Android 16 host, no root,
// SELinux enforcing).
//
// How it works:
//  - The loader (or, for images the guest linker maps at runtime, the
//    run_program_hooked shim) rewrites the GOT slots of the target
//    symbols (open/openat/ioctl/mmap/close/syscall, plus bionic's
//    __system_property_*) in every loaded guest image to point at the
//    hook functions in this file. The original addresses are saved so
//    the hooks can pass non-virtual calls through to the real libc.
//  - A hook that sees a guest-only device path (/dev/binder,
//    /dev/hwbinder, /dev/vndbinder, /dev/ashmem, /dev/__properties__)
//    returns a *real host fd* backing a virtual device (a dup of a
//    BinderChannel client end, or a memfd), and records it in the fd
//    registry. Later ioctl/mmap/close calls on that fd are dispatched
//    by kind. Because virtual fds are real fds, read/write/fcntl/poll
//    on them keep working through the host kernel with no hook.
//  - Binder ioctls are routed to the user-space Binder stub
//    (binder.h): BINDER_VERSION, BINDER_WRITE_READ (BC_TRANSACTION
//    parsed and routed through a BinderChannel to the shared
//    BinderRouter in the supervisor process), BINDER_SET_MAX_THREADS,
//    BINDER_SET_CONTEXT_MGR, ... See virt_devices.cpp for the exact
//    list and what is still unimplemented.
//  - Ashmem is backed by memfd: SET_SIZE is ftruncate, GET_SIZE is
//    the stored size, SET/GET_NAME keep a per-fd name.
//  - Properties live in an in-memory PropertyStore seeded from the
//    guest build.prop (or built-in AOSP 10 defaults). Guest code that
//    calls __system_property_get/read/find/foreach through its PLT
//    gets answers from the store. open("/dev/__properties__") returns
//    a memfd for now; serialising a byte-faithful AOSP 10
//    serialized-contexts property area into it is a later step (see
//    the M2.2 doc), so bionic's own mmap-based property reader still
//    sees an empty area.
//
// What this does NOT do (honest limits):
//  - Only calls that go through a patched PLT/GOT slot are seen.
//    Raw syscall instructions in guest code, and calls inside a
//    library that resolve without the PLT (e.g. bionic libc's own
//    internal calls, or a statically linked guest), bypass the hooks.
//    Hooking the "syscall" PLT symbol catches the common
//    syscall(SYS_...) wrapper path.
//  - A guest fd obtained by dup()/dup2()/fcntl(F_DUPFD) of a virtual
//    fd is not tracked yet; ioctl on the duplicate returns ENOTTY.
//  - No fd passing (SCM_RIGHTS) in binder transactions and no
//    server-side incoming transactions yet (a looper thread waiting
//    for work gets an empty read after a short sleep, so it does not
//    spin). Refcounting and death notifications ARE tracked now
//    (BinderRouter, adapted from the vphone-oss vbinder node/ref
//    tables — see docs/PHASE2-VPHONE-OSS.md), including
//    flat_binder_object translation in BC_TRANSACTION offsets.
//
// ---- Rootfs path redirect (M2.3) ------------------------------------
// The guest has no chroot (an unprivileged app cannot chroot), so a
// guest process's absolute paths would otherwise hit the HOST
// filesystem: init would read the host's /init.rc and /system/build.prop
// and the guest linker would load the host's /system/lib64/*.so.
// VirtualDeviceManager::set_rootfs_prefix() points the manager at the
// extracted guest rootfs; open_virtual()/openat_virtual() then redirect
// absolute guest-system paths (/system/..., /vendor/..., /init.rc,
// /default.prop, ...) to <rootfs><path> — but ONLY when that file
// exists in the rootfs, so /proc, /sys, /dev and anything the rootfs
// does not provide still fall through to the host. Two limits:
//   * The guest linker loads init's DT_NEEDED *before* the shim
//     installs the GOT hooks, so library resolution in that window
//     relies on LD_LIBRARY_PATH (set by the JNI layer), not on this
//     redirect. The redirect covers everything opened after the shim
//     runs: init's own opens, dlopen, and all later guest processes.
//   * Writes are not redirected: O_CREAT of a path that does not exist
//     in the rootfs falls through to the host (and fails there — the
//     guest cannot write to the host /system or /data). A writable
//     guest /data is an M2.4 item.

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "binder.h"
#include "elf_loader.h"
#include "vfs.h"

namespace openphone::guest {

// ---- Property store -------------------------------------------------
// In-memory system properties, seeded from a guest build.prop file
// (key=value lines, '#' comments) or from built-in AOSP 10 defaults.
class PropertyStore {
public:
    void set_defaults();  // ro.build.version.release=10, sdk=29, ...
    bool load_from_string(const std::string& text);  // build.prop text
    bool load_build_prop(const std::string& path);   // false if unreadable
    std::string get(const std::string& name, const std::string& def = "") const;
    bool set(const std::string& name, const std::string& value);
    std::vector<std::pair<std::string, std::string>> all() const;
    size_t size() const;

private:
    mutable std::mutex mu_;
    std::map<std::string, std::string> props_;
};

// ---- Virtual devices ------------------------------------------------
enum class VirtFdKind { kBinder, kHwBinder, kVndBinder, kAshmem, kProperties };

// One virtual fd: the guest-visible fd number maps to a real host fd
// plus per-device state.
struct VirtFd {
    VirtFdKind kind = VirtFdKind::kBinder;
    int host_fd = -1;  // dup'd BinderChannel client end, or a memfd
    // Ashmem state.
    std::string ashmem_name = "dev/ashmem";
    size_t ashmem_size = 0;
    unsigned long ashmem_prot_mask = 0x7;  // PROT_READ|PROT_WRITE|PROT_EXEC
    // Binder state.
    int binder_max_threads = 15;
    bool binder_is_context_mgr = false;
    bool binder_looper_entered = false;
};

// Owns the fd registry and dispatches hook calls to the right virtual
// device. One manager per guest instance; the active one is reached
// through the global set by GuestInterposition (or the host test).
class VirtualDeviceManager {
public:
    // Attach one binder domain (binder / hwbinder / vndbinder). The
    // router and channel must outlive the manager; the channel's
    // server thread must be running (it lives in the supervisor
    // process, so all guest processes forked from it share one router).
    void attach_binder_domain(VirtFdKind kind, BinderRouter* router, BinderChannel* channel);
    void set_property_store(PropertyStore* store);
    PropertyStore* property_store() const { return props_; }

    // Virtual filesystem (synthetic /proc, /sys, /dev — see vfs.h).
    // Owned by GuestInterposition; must outlive the manager. Null
    // (the default) disables vfs dispatch and guest /proc reads fall
    // through to the host, as before.
    void set_virtual_fs(VirtualFs* vfs);
    VirtualFs* virtual_fs() const { return vfs_; }

    // Guest rootfs for the M2.3 path redirect (see header doc). Empty
    // (the default) disables the redirect. Set once, before the guest
    // is forked; only read afterwards, so it is safe across fork.
    void set_rootfs_prefix(const std::string& rootfs);
    std::string rootfs_prefix() const;

    // Open <rootfs><path> when path is an absolute guest-system path
    // and that file exists in the rootfs. Returns true when the call
    // was handled (fd_out set, -1 on open failure with errno set);
    // false means "not a redirectable path / not in the rootfs — call
    // the real open". Called by open_virtual()/openat_virtual() after
    // the virtual-device check, so the hooks get it for free.
    bool open_rootfs_redirect(const char* path, int flags, mode_t mode, int* fd_out);

    bool is_virtual_fd(int fd) const;

    // Dispatchers, called from the GOT hooks. Each returns true when
    // the path/fd is a virtual device (the call was handled); false
    // means "not virtual, call the real libc function".
    bool open_virtual(const char* path, int flags, mode_t mode, int* fd_out);
    bool openat_virtual(int dirfd, const char* path, int flags, mode_t mode, int* fd_out);
    // ret_out = ioctl return value; errno_out = errno to set on -1.
    bool ioctl_virtual(int fd, unsigned long request, void* arg, int* ret_out, int* errno_out);
    // Virtual-fs dispatch (vfs.h): true when fd is a virtual-fs fd
    // (the call was handled); ret_out is the result, errno_out the
    // errno to set when it is negative. False means "not a virtual
    // fd — call the real libc function".
    bool read_virtual(int fd, void* buf, size_t n, ssize_t* ret_out, int* errno_out);
    bool write_virtual(int fd, const void* buf, size_t n, ssize_t* ret_out, int* errno_out);
    bool lseek_virtual(int fd, off_t off, int whence, off_t* ret_out, int* errno_out);
    // True when the path is a virtual-fs path and the readlink was
    // handled (ret_out = bytes stored, or -1 with errno_out set when
    // the node does not exist); false means "fall through to the real
    // readlink" (not a virtual path, or a virtual regular file, for
    // which the host readlink gives the same EINVAL).
    bool readlink_virtual(const char* path, char* buf, size_t cap, ssize_t* ret_out,
                          int* errno_out);
    // ret_out = mapping, or MAP_FAILED (errno_out set).
    bool mmap_virtual(void* addr, size_t len, int prot, int flags, int fd, off_t off,
                      void** ret_out, int* errno_out);
    // True when fd is virtual; the underlying host fd is already closed.
    bool close_virtual(int fd);

    // Pass-through helpers for the hooks. These call the saved
    // original libc function when one was captured at install time,
    // else a raw syscall — never the PLT, so they cannot re-enter a hook.
    static int real_open(const char* path, int flags, mode_t mode);
    static int real_openat(int dirfd, const char* path, int flags, mode_t mode);
    static int real_close(int fd);
    static int real_ioctl(int fd, unsigned long request, void* arg);
    static void* real_mmap(void* addr, size_t len, int prot, int flags, int fd, off_t off);
    static long real_syscall(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
    static ssize_t real_read(int fd, void* buf, size_t n);
    static ssize_t real_write(int fd, const void* buf, size_t n);
    static off_t real_lseek(int fd, off_t off, int whence);
    static ssize_t real_readlink(const char* path, char* buf, size_t cap);
    static ssize_t real_readlinkat(int dirfd, const char* path, char* buf, size_t cap);

private:
    int new_binder_fd(VirtFdKind kind);
    int new_ashmem_fd();
    int new_properties_fd();
    int handle_binder_ioctl(VirtFd& vfd, unsigned long request, void* arg, int* errno_out);
    int handle_ashmem_ioctl(VirtFd& vfd, unsigned long request, void* arg, int* errno_out);

    mutable std::mutex mu_;
    std::map<int, VirtFd> fds_;
    PropertyStore* props_ = nullptr;
    VirtualFs* vfs_ = nullptr;
    // Guest rootfs prefix for the M2.3 path redirect (empty = off).
    std::string rootfs_;
    // One router+channel per binder domain.
    struct BinderDomain {
        BinderRouter* router = nullptr;
        BinderChannel* channel = nullptr;
        std::mutex tx_mu;  // serialises transactions on this channel
    };
    std::map<VirtFdKind, std::unique_ptr<BinderDomain>> binder_domains_;
};

// ---- GuestInterposition ---------------------------------------------
// Owns one guest instance's virtual-device world: three binder domains
// (binder/hwbinder/vndbinder, each with its own router + channel whose
// server thread runs in this process), the property store, and the fd
// manager. Must stay alive for the whole guest run: the channel server
// threads serve BC_TRANSACTIONs from every guest process forked after
// init(), and the manager is what the GOT hooks dispatch to.
class GuestInterposition {
public:
    GuestInterposition();
    ~GuestInterposition();
    GuestInterposition(const GuestInterposition&) = delete;
    GuestInterposition& operator=(const GuestInterposition&) = delete;

    // Seed properties from <rootfs>/system/build.prop (falls back to
    // built-in AOSP 10 defaults when the file is missing) and start
    // the three binder channels. Returns false when a channel fails.
    bool init(const std::string& build_prop_path);

    // Point the manager's path redirect at the extracted guest rootfs
    // (same string as the rootfs argument of the JNI call). Must be
    // called after init() and before the guest is forked.
    void set_rootfs(const std::string& rootfs);

    VirtualDeviceManager* manager() { return &vdev_; }
    PropertyStore* properties() { return &props_; }
    VirtualFs* virtual_fs() { return &vfs_; }
    BinderRouter* binder_router() { return &binder_router_; }
    BinderRouter* hwbinder_router() { return &hw_router_; }
    BinderRouter* vndbinder_router() { return &vnd_router_; }

private:
    BinderRouter binder_router_;
    BinderRouter hw_router_;
    BinderRouter vnd_router_;
    BinderChannel binder_channel_;
    BinderChannel hw_channel_;
    BinderChannel vnd_channel_;
    PropertyStore props_;
    VirtualFs vfs_;
    VirtualDeviceManager vdev_;
};

// ---- GOT hooks ------------------------------------------------------
// The active manager the hooks dispatch to (null = pass everything
// through to the real libc). Set by GuestInterposition::init and by
// the host test.
void set_active_manager(VirtualDeviceManager* mgr);
VirtualDeviceManager* active_manager();

// One hook per intercepted PLT symbol. Signatures match the libc
// functions they replace (variadic where the original is variadic).
int guest_open_hook(const char* path, int flags, ...);
int guest_openat_hook(int dirfd, const char* path, int flags, ...);
int guest_ioctl_hook(int fd, unsigned long request, ...);
void* guest_mmap_hook(void* addr, size_t length, int prot, int flags, int fd, off_t offset);
int guest_close_hook(int fd);
ssize_t guest_read_hook(int fd, void* buf, size_t n);
ssize_t guest_write_hook(int fd, const void* buf, size_t n);
off_t guest_lseek_hook(int fd, off_t off, int whence);
ssize_t guest_readlink_hook(const char* path, char* buf, size_t cap);
ssize_t guest_readlinkat_hook(int dirfd, const char* path, char* buf, size_t cap);
long guest_syscall_hook(long nr, ...);
// Bionic property API (sys/system_properties.h). get/read return the
// value length, 0 when the property does not exist; find returns a
// heap-allocated prop_info in the AOSP 10 layout (serial u32 @0,
// value[92] @4, name @96, sizeof 96) owned by the manager.
int guest_system_property_get_hook(const char* name, char* value);
int guest_system_property_read_hook(const void* pi, char* name, char* value);
const void* guest_system_property_find_hook(const char* name);
int guest_system_property_foreach_hook(void (*fn)(const void* pi, void* cookie), void* cookie);

// Patch the GOT slots of the target symbols in every image our loader
// has mapped so far (load_program/load_library). Idempotent: slots
// already pointing at a hook are left alone. Returns false when no
// manager is active.
bool install_interposition_hooks();

// Same, but enumerates every ELF image currently mapped in this
// process via /proc/self/maps (used by the run_program_hooked shim,
// after the guest linker has relocated everything the loader never
// saw). Images that are the host executable, this library, or the
// guest interpreter are skipped.
bool install_interposition_hooks_for_process();

}  // namespace openphone::guest
