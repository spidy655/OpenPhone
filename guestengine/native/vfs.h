// OpenPhone Phase 2 (M2.4) — virtual filesystem layer: synthetic
// /proc, /sys and /dev for the AOSP guest.
//
// The node table and the content generators are adapted from the
// user-supplied vphone-oss clean-room skeleton (src/userkernel/vfs.c,
// include/vfs.h) and rewritten here in our own C++ structure — no
// vphone-oss header is included and no file was copied wholesale.
// (Attribution in docs/ is the parent's job.)
//
// What it does: a table of nodes maps a normalised guest path to a
// kind (generated text, directory listing, device, symlink). Opening
// a node renders its whole content once into a heap buffer owned by
// a virtual-file slot; read/lseek/close then behave like a regular
// in-memory file. Nothing is ever proxied to the host, and no host
// path, host pid, host socket or host package name is observable.
//
// Anti-fingerprint invariants (same as the skeleton):
//   - TracerPid is always 0, Seccomp is always 0, NoNewPrivs is 0.
//   - The only pid that appears anywhere is the guest pid (plus the
//     synthetic guest init pid 1).
//   - /proc/net entries are header-only, so host sockets never leak.
//   - uname-ish strings look like an Android 12 device.
//   - /proc/self/exe -> /system/bin/app_process.
//
// Virtual fds live at base 0x40000000 so they can never collide with
// host fds. /dev/binder, /dev/hwbinder and /dev/vndbinder are
// registered here as DEVICE nodes; their ioctls are NOT handled here
// — read() on them returns 0 and write() accepts bytes — the parent
// (VirtualDeviceManager in virt_devices.cpp) owns the binder routing
// and must dispatch on is_device_fd().
//
// Thread safety: every public method takes the one internal mutex.
// No global mutable state: the parent owns one VirtualFs per guest.
//
// Wiring (see the bottom of this header): the parent checks
// is_virtual_path() in the open/openat hook before falling through
// to the real open, and dispatches read/write/lseek/close/readlink
// on virtual fds to this class.

#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace openphone::guest {

// Virtual fd space. vfd = kVfdBase + slot index.
inline constexpr int kVfdBase = 0x40000000;
inline constexpr int kMaxVFiles = 128;
inline constexpr int kMaxPath = 256;

// Guest identity: strings only, no fds. pid/uid/gid are the only
// numbers the guest may ever observe; package_name and process_name
// are sanitised at init (alnum plus . _ - : @ + space, '/' ends the
// name) so a hostile string cannot smuggle a path out.
struct GuestIdentity {
    int pid = 1;
    int uid = 10000;
    int gid = 10000;
    std::string package_name;   // e.g. "com.example.guest"
    std::string process_name;   // e.g. "com.example.guest"; "" -> "app_process"
    std::string rootfs;         // guest rootfs prefix (informational here)
};

class VirtualFs {
public:
    VirtualFs();
    VirtualFs(const VirtualFs&) = delete;
    VirtualFs& operator=(const VirtualFs&) = delete;

    // (Re)initialise for one guest: resets open files, the comm/oom
    // overrides and the boot clock, and sanitises the identity.
    void init(const GuestIdentity& identity);
    bool ready() const;

    // ---- path queries ------------------------------------------------
    // True when the path is a node in the table, or under a prefix
    // this layer owns (/proc, /sys/devices/virtual, /sys/class,
    // /dev/binder*). Unknown children of an owned prefix count as
    // virtual (open() on them returns -ENOENT) so they are never
    // forwarded to the host. Relative paths are never virtual.
    bool is_virtual_path(const char* path);

    // Number of nodes in the static table.
    int node_count() const;

    // True when fd is an open virtual fd of this instance.
    bool is_virtual_fd(int fd);
    // True when fd is an open virtual fd whose node is a DEVICE
    // (/dev/binder*). The parent routes ioctls on such fds to the
    // binder stub instead of this class.
    bool is_device_fd(int fd);

    // ---- descriptors -------------------------------------------------
    // Open a virtual node. Returns a virtual fd (>= kVfdBase) or a
    // negative errno: -ENOENT (unknown node / wrong pid), -EISDIR
    // (directory), -ELOOP (symlink — use readlink()), -ENOTDIR
    // (trailing slash on a non-directory), -EACCES (write access to
    // a read-only node), -EINVAL (relative path), -ENAMETOOLONG,
    // -EMFILE (no free slot), -ENOMEM. The caller must have checked
    // is_virtual_path() first; a non-virtual path also gives -ENOENT.
    // Content is rendered once at open; a later write to a writable
    // node (comm, oom_*) changes the stored state, so a fresh open
    // sees the new value.
    int open(const char* path, int flags);
    ssize_t read(int vfd, void* buf, size_t n);
    ssize_t write(int vfd, const void* buf, size_t n);
    off_t lseek(int vfd, off_t off, int whence);
    int close(int vfd);

    // ---- path operations (no fd needed) ------------------------------
    // Read a symlink target (only /proc/self/exe and /proc/self/cwd
    // are symlinks). Returns bytes stored (NUL-terminated when there
    // is room), or -ENOENT / -EINVAL (not a symlink).
    int readlink(const char* path, char* buf, size_t cap);
    // Render a node's content without opening it. Returns bytes
    // stored (NUL-terminated when there is room), or -ENOENT.
    // Device nodes render as empty (0 bytes).
    int snapshot(const char* path, char* buf, size_t cap);

    // ---- state visible to generators (used by the node table) --------
    int guest_pid() const { return identity_.pid; }
    int guest_uid() const { return identity_.uid; }
    int guest_gid() const { return identity_.gid; }
    // Effective process name: the comm override when written, else
    // the sanitised process name, else "app_process".
    std::string guest_name() const;
    std::string guest_package() const;
    int oom_score_adj() const { return oom_score_adj_; }
    int oom_adj() const { return oom_adj_; }
    // Guest uptime in seconds: monotonic time since init plus a
    // fixed 2500 s offset, so the guest looks long-running.
    double guest_uptime() const;

    // Writable-node state (called by the put callbacks).
    // Returns bytes consumed or -EINVAL.
    int set_comm(const void* buf, size_t n);
    int set_oom_score_adj(const void* buf, size_t n);
    int set_oom_adj(const void* buf, size_t n);

private:
    // Node kinds. kGenerated text is produced by gen on open;
    // kDirectory's gen lists entries and open gives -EISDIR; kDevice
    // carries no byte stream (ioctls routed by the caller); kSymlink's
    // target is content (fixed) or gen (computed, e.g. /proc/self/cwd).
    enum class NodeKind { kGenerated, kDirectory, kDevice, kSymlink };
    // Generator contract: append the node's content to `out` and
    // return its full length, or a negative errno.
    using GenFn = int (*)(const VirtualFs& fs, const std::string& path, std::string& out);
    // Write side of a writable node; returns bytes consumed or -errno.
    using PutFn = int (*)(VirtualFs& fs, const std::string& path, const void* buf, size_t n);
    struct Node {
        const char* path;  // canonical path; one segment may be "*"
        NodeKind kind;
        bool writable;
        const char* content;  // kSymlink with a fixed target
        GenFn gen;
        PutFn put;
    };
    struct OpenFile {
        bool used = false;
        const Node* node = nullptr;
        std::string buf;  // rendered content (empty for devices)
        size_t off = 0;
        int flags = 0;
        std::string path;
    };

    // The static node table (defined in vfs.cpp); *count gets its size.
    static const Node* node_table(int* count);

    const Node* lookup(const std::string& norm) const;
    static bool owned_prefix(const std::string& norm);
    static int normalise(const char* in, std::string& out, bool* is_dir);
    // Render a node's content for `path` (already normalised).
    // Returns the full length, or a negative errno.
    int render(const Node* node, const std::string& path, std::string& out) const;
    OpenFile* slot(int vfd);
    const OpenFile* slot(int vfd) const;

    // Recursive: generators call the public guest_*() accessors while
    // a public method already holds the lock.
    mutable std::recursive_mutex mu_;
    GuestIdentity identity_;
    std::string name_;     // sanitised process_name
    std::string package_;  // sanitised package_name
    std::string comm_;     // /proc/self/comm override ("" = unset)
    int oom_score_adj_ = 0;
    int oom_adj_ = 0;
    int64_t boot_ns_ = 0;  // CLOCK_MONOTONIC at init
    bool ready_ = false;
    std::vector<OpenFile> files_;  // size kMaxVFiles, indexed by vfd - kVfdBase
};

// ---- Wiring: how VirtualDeviceManager dispatches to VirtualFs --------
// The parent owns one VirtualFs per guest (e.g. a member of
// GuestInterposition, initialised with the guest's pid/uid/gid/
// package). In the GOT hooks, in order:
//   open/openat:  if (vfs.is_virtual_path(path)) {
//                     int vfd = vfs.open(path, flags);
//                     if (vfd >= 0) return vfd;          // virtual fd
//                     errno = -vfd; return -1;           // -ENOENT etc.
//                 }
//                 // else: fall through to the real open / rootfs redirect.
//   read:         if (vfs.is_virtual_fd(fd)) return vfs.read(fd, buf, n);
//   write:        if (vfs.is_virtual_fd(fd)) return vfs.write(fd, buf, n);
//   lseek:        if (vfs.is_virtual_fd(fd)) return vfs.lseek(fd, off, whence);
//   close:        if (vfs.is_virtual_fd(fd)) return vfs.close(fd);
//   readlink:     if (vfs.is_virtual_path(path)) {
//                     int n = vfs.readlink(path, buf, cap);
//                     if (n >= 0) return n;
//                     if (n == -ENOENT) { errno = ENOENT; return -1; }
//                     // -EINVAL means "not a symlink": fall through.
//                 }
//   ioctl:        if (vfs.is_device_fd(fd)) -> binder routing in
//                 virt_devices.cpp (VirtualFs never sees ioctls).
//   mmap:         virtual fds are never mmap-able here; binder/ashmem/
//                 properties fds keep their existing host-fd backing.
// Note the fd spaces never overlap: VirtualFs fds are >= 0x40000000
// while VirtualDeviceManager's are real host fds, so is_virtual_fd()
// alone is a safe dispatch test for read/write/lseek/close.

}  // namespace openphone::guest
