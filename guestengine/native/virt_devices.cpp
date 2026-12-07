// OpenPhone Phase 2 (M2.2, part A) — syscall interposition implementation.
// See virt_devices.h for the design and honest limits.
//
// Protocol constants are grounded in the AOSP 10 source on disk
// (aosp/bionic/libc/kernel/uapi/linux/android/binder.h and
// aosp/bionic/libc/kernel/uapi/linux/ashmem.h) and in
// bionic/libc/system_properties (prop_info layout, __system_property_get
// return semantics: length of value, 0 when absent).
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "virt_devices.h"

#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <set>
#include <thread>

#include "elf_loader.h"

namespace openphone::guest {
namespace {

// ---- Saved originals (captured when a GOT slot is first patched) ----
using OpenFn = int (*)(const char*, int, ...);
using OpenatFn = int (*)(int, const char*, int, ...);
using IoctlFn = int (*)(int, unsigned long, ...);
using MmapFn = void* (*)(void*, size_t, int, int, int, off_t);
using CloseFn = int (*)(int);
using SyscallFn = long (*)(long, ...);
using ReadFn = ssize_t (*)(int, void*, size_t);
using WriteFn = ssize_t (*)(int, const void*, size_t);
using LseekFn = off_t (*)(int, off_t, int);
using ReadlinkFn = ssize_t (*)(const char*, char*, size_t);
using ReadlinkatFn = ssize_t (*)(int, const char*, char*, size_t);

OpenFn g_real_open = nullptr;
OpenFn g_real_open64 = nullptr;
OpenatFn g_real_openat = nullptr;
OpenatFn g_real_openat64 = nullptr;
IoctlFn g_real_ioctl = nullptr;
MmapFn g_real_mmap = nullptr;
MmapFn g_real_mmap64 = nullptr;
CloseFn g_real_close = nullptr;
SyscallFn g_real_syscall = nullptr;
ReadFn g_real_read = nullptr;
WriteFn g_real_write = nullptr;
LseekFn g_real_lseek = nullptr;
ReadlinkFn g_real_readlink = nullptr;
ReadlinkatFn g_real_readlinkat = nullptr;

// Guest libc's __errno_location, resolved from the mapped images.
// The host and guest libcs lay TLS out differently — their errno
// slots sit at different offsets from the thread pointer (seen
// 2026-12-07 on x86-64: host errno at TP-0xa0, guest errno at
// TP-0x78) — so host code must never read or write the `errno`
// macro while the thread pointer is the guest's: it would touch
// the wrong TLS slot and the guest would see a stale errno (0).
// The manager reports errors as plain ints; the hook writes the
// guest's errno through the guest's own __errno_location, called
// with the guest thread pointer active. Null when no guest libc
// was resolved (host-only context), where plain errno is correct.
using ErrnoLocationFn = int* (*)(void);
ErrnoLocationFn g_guest_errno_location = nullptr;

void set_guest_errno(int err) {
    if (g_guest_errno_location) {
        *g_guest_errno_location() = err;
    } else {
        errno = err;
    }
}

VirtualDeviceManager* g_active_manager = nullptr;

// ---- Binder UAPI (AOSP 10, 64-bit) ---------------------------------
// Layouts verified against aosp/bionic/libc/kernel/uapi/linux/android/binder.h.
// NOTE the field order in binder_write_read: write_size, write_consumed,
// write_buffer, read_size, read_consumed, read_buffer.
struct BinderWriteRead {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};
static_assert(sizeof(BinderWriteRead) == 48, "binder_write_read must be 48 bytes");

struct BinderTransactionData {
    uint64_t target;  // union { u32 handle; u64 ptr; } — low 32 bits = handle
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t sender_pid;
    int32_t sender_euid;
    uint64_t data_size;
    uint64_t offsets_size;
    uint64_t data_buffer;
    uint64_t data_offsets;
};
static_assert(sizeof(BinderTransactionData) == 64,
              "binder_transaction_data must be 64 bytes");

struct BinderPtrCookie {
    uint64_t ptr;
    uint64_t cookie;
};
static_assert(sizeof(BinderPtrCookie) == 16, "binder_ptr_cookie must be 16 bytes");

struct BinderHandleCookie {
    uint32_t handle;
    uint64_t cookie;
} __attribute__((packed));
static_assert(sizeof(BinderHandleCookie) == 12, "binder_handle_cookie must be 12 bytes");

struct BinderPriDesc {
    int32_t priority;
    uint32_t desc;
};
static_assert(sizeof(BinderPriDesc) == 8, "binder_pri_desc must be 8 bytes");

struct BinderTransactionDataSg {
    BinderTransactionData transaction_data;
    uint64_t buffers_size;
};
static_assert(sizeof(BinderTransactionDataSg) == 72, "binder_transaction_data_sg must be 72");

struct FlatBinderObject {
    uint32_t type;
    uint32_t flags;
    uint64_t binder;
    uint64_t cookie;
};
static_assert(sizeof(FlatBinderObject) == 24, "flat_binder_object must be 24 bytes");

struct BinderNodeDebugInfo {
    uint64_t ptr;
    uint64_t cookie;
    uint32_t has_strong_ref;
    uint32_t has_weak_ref;
};
static_assert(sizeof(BinderNodeDebugInfo) == 24, "binder_node_debug_info must be 24 bytes");

struct BinderNodeInfoForRef {
    uint32_t handle;
    uint32_t strong_count;
    uint32_t weak_count;
    uint32_t reserved1;
    uint32_t reserved2;
    uint32_t reserved3;
};
static_assert(sizeof(BinderNodeInfoForRef) == 24, "binder_node_info_for_ref must be 24 bytes");

// The _IOW/_IOR/_IO macros encode the payload size in the command
// value, so the struct types above must match the kernel UAPI sizes
// exactly — a wrong size silently produces a wrong command number.
#define BC_TRANSACTION _IOW('c', 0, BinderTransactionData)
#define BC_REPLY _IOW('c', 1, BinderTransactionData)
#define BC_ACQUIRE_RESULT _IOW('c', 2, int32_t)
#define BC_FREE_BUFFER _IOW('c', 3, uint64_t)
#define BC_INCREFS _IOW('c', 4, uint32_t)
#define BC_ACQUIRE _IOW('c', 5, uint32_t)
#define BC_RELEASE _IOW('c', 6, uint32_t)
#define BC_DECREFS _IOW('c', 7, uint32_t)
#define BC_INCREFS_DONE _IOW('c', 8, BinderPtrCookie)
#define BC_ACQUIRE_DONE _IOW('c', 9, BinderPtrCookie)
#define BC_ATTEMPT_ACQUIRE _IOW('c', 10, BinderPriDesc)
#define BC_REGISTER_LOOPER _IO('c', 11)
#define BC_ENTER_LOOPER _IO('c', 12)
#define BC_EXIT_LOOPER _IO('c', 13)
#define BC_REQUEST_DEATH_NOTIFICATION _IOW('c', 14, BinderHandleCookie)
#define BC_CLEAR_DEATH_NOTIFICATION _IOW('c', 15, BinderHandleCookie)
#define BC_DEAD_BINDER_DONE _IOW('c', 16, uint64_t)
#define BC_TRANSACTION_SG _IOW('c', 17, BinderTransactionDataSg)
#define BC_REPLY_SG _IOW('c', 18, BinderTransactionDataSg)

#define BR_ERROR _IOR('r', 0, int32_t)
#define BR_OK _IO('r', 1)
#define BR_TRANSACTION _IOR('r', 2, BinderTransactionData)
#define BR_REPLY _IOR('r', 3, BinderTransactionData)
#define BR_DEAD_REPLY _IO('r', 5)
#define BR_TRANSACTION_COMPLETE _IO('r', 6)
#define BR_DEAD_BINDER _IO('r', 15)
#define BR_FAILED_REPLY _IO('r', 17)

#define BINDER_WRITE_READ _IOWR('b', 1, BinderWriteRead)
#define BINDER_SET_IDLE_TIMEOUT _IOW('b', 3, int64_t)
#define BINDER_SET_MAX_THREADS _IOW('b', 5, uint32_t)
#define BINDER_SET_IDLE_PRIORITY _IOW('b', 6, int32_t)
#define BINDER_SET_CONTEXT_MGR _IOW('b', 7, int32_t)
#define BINDER_THREAD_EXIT _IOW('b', 8, int32_t)
#define BINDER_VERSION _IOWR('b', 9, int32_t)
#define BINDER_GET_NODE_DEBUG_INFO _IOWR('b', 11, BinderNodeDebugInfo)
#define BINDER_GET_NODE_INFO_FOR_REF _IOWR('b', 12, BinderNodeInfoForRef)
#define BINDER_SET_CONTEXT_MGR_EXT _IOW('b', 13, FlatBinderObject)

// 64-bit kernels report protocol version 8, 32-bit report 7
// (BINDER_CURRENT_PROTOCOL_VERSION in the AOSP 10 UAPI header).
#if defined(__LP64__)
constexpr int32_t kBinderProtocolVersion = 8;
#else
constexpr int32_t kBinderProtocolVersion = 7;
#endif

constexpr uint32_t kTfOneWay = 0x01;

// flat_binder_object types (AOSP 10, include/binder/IBinder.h).
// Used to translate objects in a transaction's offsets array, the way
// the kernel driver does (adapted from the user-supplied vphone-oss
// clean-room skeleton's vbinder.c object translation).
constexpr uint32_t kBinderTypeBinder = 0x73626274;      // 'sbbt'
constexpr uint32_t kBinderTypeWeakBinder = 0x77626274;  // 'wbbt'
constexpr uint32_t kBinderTypeHandle = 0x73687464;      // 'shdt'
constexpr uint32_t kBinderTypeWeakHandle = 0x77686474;  // 'whdt'
constexpr uint32_t kBinderTypeFd = 0x66646474;          // 'fdht'

// Command payload sizes, from the kernel driver (binder.c).
// BC_INCREFS_DONE / BC_ACQUIRE_DONE carry binder_ptr_cookie (16 bytes);
// BC_REQUEST/CLEAR_DEATH_NOTIFICATION carry binder_handle_cookie
// (u32 handle + u64 cookie, packed = 12 bytes).
constexpr size_t kSizePtrCookie = 16;
constexpr size_t kSizeHandleCookie = 12;
constexpr size_t kSizePriDesc = 8;

// ---- Ashmem UAPI (AOSP 10, ashmem.h; magic 0x77) -------------------
#define ASHMEM_SET_NAME _IOW(0x77, 1, char[256])
#define ASHMEM_GET_NAME _IOR(0x77, 2, char[256])
#define ASHMEM_SET_SIZE _IOW(0x77, 3, size_t)
#define ASHMEM_GET_SIZE _IO(0x77, 4)
#define ASHMEM_SET_PROT_MASK _IOW(0x77, 5, unsigned long)
#define ASHMEM_GET_PROT_MASK _IO(0x77, 6)
#define ASHMEM_PIN _IOW(0x77, 7, uint64_t)   // struct ashmem_pin is 8 bytes
#define ASHMEM_UNPIN _IOW(0x77, 8, uint64_t)
#define ASHMEM_GET_PIN_STATUS _IO(0x77, 9)
#define ASHMEM_PURGE_ALL_CACHES _IO(0x77, 10)
constexpr size_t kAshmemNameLen = 256;

// ---- Fake prop_info (AOSP 10 layout, prop_info.h) ------------------
// serial u32 @0 (top byte = value length), value[92] @4, name @96.
struct FakePropInfo {
    uint32_t serial;
    char value[92];
    char name[0];
};
static_assert(sizeof(FakePropInfo) == 96, "prop_info must be 96 bytes");
static_assert(offsetof(FakePropInfo, value) == 4, "prop_info.value at 4");
static_assert(offsetof(FakePropInfo, name) == 96, "prop_info.name at 96");
constexpr size_t kPropValueMax = 92;
constexpr size_t kPropNameMax = 32;

// How long a looper thread with no incoming work sleeps inside a
// BINDER_WRITE_READ before returning an empty read. Server-side
// incoming transactions are not delivered yet (see header), so without
// the sleep a looper would spin at 100% CPU.
constexpr int kEmptyBinderReadSleepMs = 20;

bool is_virtual_device_path(const char* path, VirtFdKind* kind_out) {
    if (std::strcmp(path, "/dev/binder") == 0) {
        *kind_out = VirtFdKind::kBinder;
        return true;
    }
    if (std::strcmp(path, "/dev/hwbinder") == 0) {
        *kind_out = VirtFdKind::kHwBinder;
        return true;
    }
    if (std::strcmp(path, "/dev/vndbinder") == 0) {
        *kind_out = VirtFdKind::kVndBinder;
        return true;
    }
    if (std::strcmp(path, "/dev/ashmem") == 0) {
        *kind_out = VirtFdKind::kAshmem;
        return true;
    }
    if (std::strcmp(path, "/dev/__properties__") == 0) {
        *kind_out = VirtFdKind::kProperties;
        return true;
    }
    return false;
}

// Read /proc/self/maps into lines; helper for the process-wide scan.
// Uses raw syscalls, not real_open/real_close: this runs in the
// installer under the host thread pointer, where the saved original
// (a guest-libc function) would read the wrong TLS.
bool read_self_maps(std::string* out) {
    int fd = (int)::syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return false;
    char buf[8192];
    out->clear();
    while (true) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        out->append(buf, (size_t)n);
    }
    ::syscall(SYS_close, fd);
    return true;
}

uintptr_t page_align_down(uintptr_t v, size_t ps) { return v & ~(ps - 1); }
uintptr_t page_align_up(uintptr_t v, size_t ps) { return (v + ps - 1) & ~(ps - 1); }

// Current protection bits of the mapping containing addr, or -1.
int page_prot(uintptr_t addr) {
    std::string maps;
    if (!read_self_maps(&maps)) return -1;
    size_t pos = 0;
    while (pos < maps.size()) {
        size_t eol = maps.find('\n', pos);
        if (eol == std::string::npos) eol = maps.size();
        std::string line = maps.substr(pos, eol - pos);
        pos = eol + 1;
        uintptr_t start = 0, end = 0;
        char perms[8] = "";
        if (std::sscanf(line.c_str(), "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (addr >= start && addr < end) {
            int prot = 0;
            if (perms[0] == 'r') prot |= PROT_READ;
            if (perms[1] == 'w') prot |= PROT_WRITE;
            if (perms[2] == 'x') prot |= PROT_EXEC;
            return prot;
        }
    }
    return -1;
}

}  // namespace

// ---- PropertyStore --------------------------------------------------

void PropertyStore::set_defaults() {
    std::lock_guard<std::mutex> lock(mu_);
    props_["ro.build.version.release"] = "10";
    props_["ro.build.version.sdk"] = "29";
    props_["ro.build.version.codename"] = "REL";
    props_["ro.build.version.incremental"] = "QQ3A.200805.001";
    props_["ro.build.id"] = "QQ3A.200805.001";
    props_["ro.build.type"] = "userdebug";
    props_["ro.product.model"] = "AOSP on ARM64";
    props_["ro.product.brand"] = "Android";
    props_["ro.product.device"] = "generic_arm64";
    props_["ro.product.manufacturer"] = "unknown";
}

bool PropertyStore::load_from_string(const std::string& text) {
    std::lock_guard<std::mutex> lock(mu_);
    size_t pos = 0;
    bool any = false;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t first = line.find_first_not_of(" \t");
        if (first == std::string::npos) continue;
        if (line[first] == '#') continue;
        size_t eq = line.find('=', first);
        if (eq == std::string::npos) continue;
        std::string key = line.substr(first, eq - first);
        size_t key_end = key.find_last_not_of(" \t");
        if (key_end != std::string::npos) key.resize(key_end + 1);
        std::string val = line.substr(eq + 1);
        size_t val_start = val.find_first_not_of(" \t");
        val = val_start == std::string::npos ? "" : val.substr(val_start);
        if (key.empty()) continue;
        props_[key] = val;
        any = true;
    }
    return any;
}

bool PropertyStore::load_build_prop(const std::string& path) {
    // Raw syscalls, not real_open/real_close (see read_self_maps):
    // the saved original is a guest-libc function and must not run
    // under the host thread pointer.
    int fd = (int)::syscall(SYS_openat, AT_FDCWD, path.c_str(), O_RDONLY, 0);
    if (fd < 0) return false;
    std::string text;
    char buf[4096];
    while (true) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        text.append(buf, (size_t)n);
    }
    ::syscall(SYS_close, fd);
    return load_from_string(text);
}

std::string PropertyStore::get(const std::string& name, const std::string& def) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = props_.find(name);
    return it == props_.end() ? def : it->second;
}

bool PropertyStore::set(const std::string& name, const std::string& value) {
    if (name.empty() || name.size() >= kPropNameMax || value.size() >= kPropValueMax) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    props_[name] = value;
    return true;
}

std::vector<std::pair<std::string, std::string>> PropertyStore::all() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::pair<std::string, std::string>> out(props_.begin(), props_.end());
    return out;
}

size_t PropertyStore::size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return props_.size();
}

// ---- VirtualDeviceManager: pass-through helpers ---------------------
// These call the saved original libc function, or a raw syscall when
// nothing was captured yet — never the PLT, so they cannot re-enter a hook.

int VirtualDeviceManager::real_open(const char* path, int flags, mode_t mode) {
    if (g_real_open) return g_real_open(path, flags, mode);
    return (int)::syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

int VirtualDeviceManager::real_openat(int dirfd, const char* path, int flags, mode_t mode) {
    if (g_real_openat) return g_real_openat(dirfd, path, flags, mode);
    return (int)::syscall(SYS_openat, dirfd, path, flags, mode);
}

int VirtualDeviceManager::real_close(int fd) {
    if (g_real_close) return g_real_close(fd);
    return (int)::syscall(SYS_close, fd);
}

int VirtualDeviceManager::real_ioctl(int fd, unsigned long request, void* arg) {
    if (g_real_ioctl) return g_real_ioctl(fd, request, arg);
    return (int)::syscall(SYS_ioctl, fd, request, arg);
}

void* VirtualDeviceManager::real_mmap(void* addr, size_t len, int prot, int flags, int fd,
                                      off_t off) {
    if (g_real_mmap) return g_real_mmap(addr, len, prot, flags, fd, off);
    return (void*)::syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}

long VirtualDeviceManager::real_syscall(long nr, long a1, long a2, long a3, long a4, long a5,
                                        long a6) {
    if (g_real_syscall) return g_real_syscall(nr, a1, a2, a3, a4, a5, a6);
    return ::syscall(nr, a1, a2, a3, a4, a5, a6);
}

ssize_t VirtualDeviceManager::real_read(int fd, void* buf, size_t n) {
    if (g_real_read) return g_real_read(fd, buf, n);
    return ::syscall(SYS_read, fd, buf, n);
}

ssize_t VirtualDeviceManager::real_write(int fd, const void* buf, size_t n) {
    if (g_real_write) return g_real_write(fd, buf, n);
    return ::syscall(SYS_write, fd, buf, n);
}

off_t VirtualDeviceManager::real_lseek(int fd, off_t off, int whence) {
    if (g_real_lseek) return g_real_lseek(fd, off, whence);
    return ::syscall(SYS_lseek, fd, off, whence);
}

ssize_t VirtualDeviceManager::real_readlink(const char* path, char* buf, size_t cap) {
    if (g_real_readlink) return g_real_readlink(path, buf, cap);
    // No SYS_readlink on arm64 — readlinkat(AT_FDCWD, ...) is the
    // same call on every arch we build for.
    return ::syscall(SYS_readlinkat, AT_FDCWD, path, buf, cap);
}

ssize_t VirtualDeviceManager::real_readlinkat(int dirfd, const char* path, char* buf,
                                              size_t cap) {
    if (g_real_readlinkat) return g_real_readlinkat(dirfd, path, buf, cap);
    return ::syscall(SYS_readlinkat, dirfd, path, buf, cap);
}

// ---- VirtualDeviceManager: registry ---------------------------------

void VirtualDeviceManager::attach_binder_domain(VirtFdKind kind, BinderRouter* router,
                                                BinderChannel* channel) {
    std::lock_guard<std::mutex> lock(mu_);
    auto dom = std::make_unique<BinderDomain>();
    dom->router = router;
    dom->channel = channel;
    binder_domains_[kind] = std::move(dom);
}

void VirtualDeviceManager::set_property_store(PropertyStore* store) {
    std::lock_guard<std::mutex> lock(mu_);
    props_ = store;
}

bool VirtualDeviceManager::is_virtual_fd(int fd) const {
    std::lock_guard<std::mutex> lock(mu_);
    return fds_.find(fd) != fds_.end();
}

int VirtualDeviceManager::new_binder_fd(VirtFdKind kind) {
    BinderChannel* channel = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = binder_domains_.find(kind);
        if (it == binder_domains_.end() || !it->second->channel ||
            !it->second->channel->ok()) {
            errno = ENODEV;
            return -1;
        }
        channel = it->second->channel;
    }
    // One dup of the channel's client end per open(); each guest fd is
    // an independent descriptor to the same socketpair, so close() on
    // one does not tear the channel down for the others.
    int host_fd = ::dup(channel->client_fd());
    if (host_fd < 0) return -1;
    VirtFd vfd;
    vfd.kind = kind;
    vfd.host_fd = host_fd;
    {
        std::lock_guard<std::mutex> lock(mu_);
        fds_[host_fd] = vfd;
    }
    log_msg(LOG_DEBUG, "virt: /dev/%s -> virtual fd %d",
            kind == VirtFdKind::kBinder ? "binder"
            : kind == VirtFdKind::kHwBinder ? "hwbinder" : "vndbinder",
            host_fd);
    return host_fd;
}

// memfd_create's libc wrapper is only declared by the NDK at
// API >= 30, but the guest runs on Android 10+ (API 29+) and the
// kernel syscall exists on any kernel >= 3.17, so call it directly
// and stay API-29 compatible. (On the host-test glibc build the
// wrapper exists, but the syscall works there too.)
static int memfd_create_syscall(const char* name, unsigned int flags) {
#ifdef SYS_memfd_create
    return (int)::syscall(SYS_memfd_create, name, flags);
#else
    (void)name;
    (void)flags;
    errno = ENOSYS;
    return -1;
#endif
}

int VirtualDeviceManager::new_ashmem_fd() {
    int host_fd = memfd_create_syscall("ashmem", MFD_CLOEXEC);
    if (host_fd < 0) return -1;
    VirtFd vfd;
    vfd.kind = VirtFdKind::kAshmem;
    vfd.host_fd = host_fd;
    {
        std::lock_guard<std::mutex> lock(mu_);
        fds_[host_fd] = vfd;
    }
    log_msg(LOG_DEBUG, "virt: /dev/ashmem -> virtual fd %d (memfd)", host_fd);
    return host_fd;
}

int VirtualDeviceManager::new_properties_fd() {
    // Placeholder until the AOSP 10 serialized-contexts property area
    // is implemented (see header): an empty memfd. mmap of it is
    // served as anonymous memory by mmap_virtual; the working property
    // route is the hooked __system_property_* API, not this fd.
    int host_fd = memfd_create_syscall("properties", MFD_CLOEXEC);
    if (host_fd < 0) return -1;
    VirtFd vfd;
    vfd.kind = VirtFdKind::kProperties;
    vfd.host_fd = host_fd;
    {
        std::lock_guard<std::mutex> lock(mu_);
        fds_[host_fd] = vfd;
    }
    log_msg(LOG_DEBUG, "virt: /dev/__properties__ -> virtual fd %d (memfd)", host_fd);
    return host_fd;
}

// ---- Rootfs path redirect (M2.3) -------------------------------------
// Guest-system paths belong to the extracted rootfs, not the host.
// Directory prefixes (matched up to the trailing '/') and exact root
// files. /data is deliberately NOT here: the rootfs ships no /data
// files, and guest writes there need a writable overlay (M2.4).
bool is_redirectable_guest_path(const char* path) {
    static const char* kPrefixes[] = {
        "/system/", "/vendor/", "/product/", "/odm/", "/oem/", "/apex/",
    };
    for (const char* p : kPrefixes) {
        if (std::strncmp(path, p, std::strlen(p)) == 0) return true;
    }
    static const char* kExact[] = {
        "/init.rc", "/init.environ.rc", "/init.usb.rc",
        "/init.usb.configfs.rc", "/init.zygote32.rc",
        "/init.zygote32_64.rc", "/init.zygote64_32.rc",
        "/default.prop", "/ueventd.rc", "/sepolicy",
    };
    for (const char* p : kExact) {
        if (std::strcmp(path, p) == 0) return true;
    }
    if (std::strncmp(path, "/fstab.", 7) == 0) return true;
    if (std::strncmp(path, "/sepolicy.", 10) == 0) return true;
    return false;
}

void VirtualDeviceManager::set_rootfs_prefix(const std::string& rootfs) {
    std::lock_guard<std::mutex> lock(mu_);
    rootfs_ = rootfs;
    while (!rootfs_.empty() && rootfs_.back() == '/') rootfs_.pop_back();
    log_msg(LOG_INFO, "virt: rootfs redirect prefix set to %s", rootfs_.c_str());
}

std::string VirtualDeviceManager::rootfs_prefix() const {
    std::lock_guard<std::mutex> lock(mu_);
    return rootfs_;
}

bool VirtualDeviceManager::open_rootfs_redirect(const char* path, int flags, mode_t mode,
                                                int* fd_out) {
    if (!path || path[0] != '/') return false;
    if (!is_redirectable_guest_path(path)) return false;
    std::string rootfs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        rootfs = rootfs_;
    }
    if (rootfs.empty()) return false;
    std::string cand = rootfs + path;
    // Only redirect when the file actually exists in the rootfs.
    // Anything else falls through to the real open (host /proc, /sys,
    // or a guest file the rootfs does not provide).
    if (::access(cand.c_str(), F_OK) != 0) return false;
    // Raw syscall, not real_open: the saved original is a guest-libc
    // function and must not run under the host thread pointer (same
    // rule as mmap_virtual / close_virtual).
    int fd = (int)::syscall(SYS_openat, AT_FDCWD, cand.c_str(), flags, mode);
    if (fd < 0) {
        // The file exists but could not be opened: report the failure
        // rather than silently falling through to the host copy,
        // which would be the wrong file.
        *fd_out = -1;
        return true;
    }
    log_msg(LOG_DEBUG, "virt: %s -> rootfs %s (fd %d)", path, cand.c_str(), fd);
    *fd_out = fd;
    return true;
}

void VirtualDeviceManager::set_virtual_fs(VirtualFs* vfs) {
    std::lock_guard<std::mutex> lock(mu_);
    vfs_ = vfs;
}

bool VirtualDeviceManager::open_virtual(const char* path, int flags, mode_t mode, int* fd_out) {
    if (!path) return false;
    VirtFdKind kind;
    if (!is_virtual_device_path(path, &kind)) {
        // M2.4: synthetic /proc, /sys (and /dev nodes not owned
        // above) come from the virtual filesystem, never the host.
        // Device nodes (/dev/binder*) are owned by the check above,
        // so they keep their channel-backed fds.
        VirtualFs* vfs = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            vfs = vfs_;
        }
        if (vfs && vfs->is_virtual_path(path)) {
            int vfd = vfs->open(path, flags);
            if (vfd >= 0) {
                *fd_out = vfd;
                return true;
            }
            // Handled: report the failure instead of falling through
            // to the host copy, which would be the wrong file.
            // (vfs.open returns -errno; the hook reads host errno,
            // so set it here.)
            errno = -vfd;
            *fd_out = -1;
            return true;
        }
        // M2.3: not a virtual device — maybe a guest-system file in
        // the rootfs.
        return open_rootfs_redirect(path, flags, mode, fd_out);
    }
    int fd = -1;
    switch (kind) {
        case VirtFdKind::kBinder:
        case VirtFdKind::kHwBinder:
        case VirtFdKind::kVndBinder: fd = new_binder_fd(kind); break;
        case VirtFdKind::kAshmem: fd = new_ashmem_fd(); break;
        case VirtFdKind::kProperties: fd = new_properties_fd(); break;
    }
    *fd_out = fd;
    return true;
}

bool VirtualDeviceManager::openat_virtual(int dirfd, const char* path, int flags, mode_t mode,
                                          int* fd_out) {
    // Guest-only device nodes are absolute paths; a relative openat
    // can never name one. (dirfd itself being a virtual fd does not
    // make a relative path virtual — devices are not directories.)
    if (!path || path[0] != '/') return false;
    (void)dirfd;
    return open_virtual(path, flags, mode, fd_out);
}

bool VirtualDeviceManager::mmap_virtual(void* addr, size_t len, int prot, int flags, int fd,
                                        off_t off, void** ret_out, int* errno_out) {
    VirtFd vfd;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = fds_.find(fd);
        if (it == fds_.end()) return false;
        vfd = it->second;
    }
    switch (vfd.kind) {
        case VirtFdKind::kAshmem:
            // memfd supports mmap natively; let the caller do the real
            // mmap on the backing fd.
            return false;
        case VirtFdKind::kBinder:
        case VirtFdKind::kHwBinder:
        case VirtFdKind::kVndBinder:
        case VirtFdKind::kProperties: {
            // The real driver hands out a buffer region for incoming
            // transactions; our router keeps reply parcels in the
            // read buffer instead, so the guest just needs writable
            // anonymous memory of the requested size. Raw syscall, not
            // real_mmap: the saved original is a guest-libc function
            // and must not run under the host thread pointer.
            void* m = (void*)::syscall(SYS_mmap, addr, len, prot,
                                        flags | MAP_ANONYMOUS, -1, 0);
            if (m == MAP_FAILED) {
                *errno_out = errno;
                *ret_out = MAP_FAILED;
            } else {
                *ret_out = m;
            }
            (void)off;
            return true;
        }
    }
    return false;
}

bool VirtualDeviceManager::read_virtual(int fd, void* buf, size_t n, ssize_t* ret_out,
                                        int* errno_out) {
    VirtualFs* vfs = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        vfs = vfs_;
    }
    if (!vfs || !vfs->is_virtual_fd(fd)) return false;
    ssize_t r = vfs->read(fd, buf, n);
    if (r < 0) {
        *errno_out = (int)-r;
        *ret_out = -1;
    } else {
        *ret_out = r;
    }
    return true;
}

bool VirtualDeviceManager::write_virtual(int fd, const void* buf, size_t n, ssize_t* ret_out,
                                         int* errno_out) {
    VirtualFs* vfs = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        vfs = vfs_;
    }
    if (!vfs || !vfs->is_virtual_fd(fd)) return false;
    ssize_t r = vfs->write(fd, buf, n);
    if (r < 0) {
        *errno_out = (int)-r;
        *ret_out = -1;
    } else {
        *ret_out = r;
    }
    return true;
}

bool VirtualDeviceManager::lseek_virtual(int fd, off_t off, int whence, off_t* ret_out,
                                         int* errno_out) {
    VirtualFs* vfs = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        vfs = vfs_;
    }
    if (!vfs || !vfs->is_virtual_fd(fd)) return false;
    off_t r = vfs->lseek(fd, off, whence);
    if (r < 0) {
        *errno_out = (int)-r;
        *ret_out = -1;
    } else {
        *ret_out = r;
    }
    return true;
}

bool VirtualDeviceManager::readlink_virtual(const char* path, char* buf, size_t cap,
                                            ssize_t* ret_out, int* errno_out) {
    VirtualFs* vfs = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        vfs = vfs_;
    }
    if (!vfs || !vfs->is_virtual_path(path)) return false;
    int n = vfs->readlink(path, buf, cap);
    if (n == -ENOENT) {
        // Owned-prefix path with no such node: never forward to the
        // host (a host pid could exist there and leak).
        *ret_out = -1;
        *errno_out = ENOENT;
        return true;
    }
    if (n < 0) return false;  // -EINVAL: not a symlink; fall through
    *ret_out = n;
    return true;
}

bool VirtualDeviceManager::close_virtual(int fd) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (vfs_ && vfs_->is_virtual_fd(fd)) {
            // vfs.close returns 0 or -errno; the fd is gone either
            // way, so the hook reports success like a real close of
            // a valid descriptor.
            vfs_->close(fd);
            return true;
        }
    }
    int host_fd = -1;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = fds_.find(fd);
        if (it == fds_.end()) return false;
        host_fd = it->second.host_fd;
        fds_.erase(it);
    }
    // Raw syscall, not real_close (see mmap_virtual): the saved
    // original is a guest-libc function.
    ::syscall(SYS_close, host_fd);
    return true;
}

// ---- Binder ioctls --------------------------------------------------

int VirtualDeviceManager::handle_binder_ioctl(VirtFd& vfd, unsigned long request, void* arg,
                                              int* errno_out) {
    if (request == BINDER_VERSION) {
        if (arg) *static_cast<int32_t*>(arg) = kBinderProtocolVersion;
        return 0;
    }
    if (request == BINDER_SET_MAX_THREADS) {
        if (arg) {
            std::lock_guard<std::mutex> lock(mu_);
            // vfd is a copy; update the registry entry by host fd.
            for (auto& kv : fds_) {
                if (kv.second.host_fd == vfd.host_fd) {
                    kv.second.binder_max_threads = (int)*static_cast<uint32_t*>(arg);
                    break;
                }
            }
        }
        return 0;
    }
    if (request == BINDER_SET_IDLE_TIMEOUT || request == BINDER_SET_IDLE_PRIORITY ||
        request == BINDER_THREAD_EXIT) {
        return 0;
    }
    if (request == BINDER_SET_CONTEXT_MGR || request == BINDER_SET_CONTEXT_MGR_EXT) {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& kv : fds_) {
            if (kv.second.host_fd == vfd.host_fd) {
                kv.second.binder_is_context_mgr = true;
                break;
            }
        }
        log_msg(LOG_INFO, "virt: binder context manager claimed (fd %d)", vfd.host_fd);
        return 0;
    }
    if (request == BINDER_GET_NODE_DEBUG_INFO || request == BINDER_GET_NODE_INFO_FOR_REF) {
        *errno_out = ENOTTY;
        return -1;
    }
    if (request != BINDER_WRITE_READ) {
        *errno_out = ENOTTY;
        return -1;
    }
    // ---- BINDER_WRITE_READ ----
    BinderDomain* dom = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = binder_domains_.find(vfd.kind);
        if (it != binder_domains_.end()) dom = it->second.get();
    }
    if (!dom || !dom->channel || !dom->channel->ok()) {
        *errno_out = ENODEV;
        return -1;
    }
    auto* bwr = static_cast<BinderWriteRead*>(arg);
    if (!bwr) {
        *errno_out = EINVAL;
        return -1;
    }
    const uint64_t write_size = bwr->write_size;
    const uint64_t read_size = bwr->read_size;
    const auto* write_buf = reinterpret_cast<const uint8_t*>(bwr->write_buffer);
    auto* read_buf = reinterpret_cast<uint8_t*>(bwr->read_buffer);
    uint64_t write_consumed = 0;
    uint64_t read_consumed = 0;

    // Serialise transactions on this domain: the channel is one
    // socketpair, and frames from concurrent guest threads must not
    // interleave.
    std::lock_guard<std::mutex> tx_lock(dom->tx_mu);

    auto need = [&](uint64_t n) { return write_consumed + n <= write_size; };
    while (write_consumed + 4 <= write_size) {
        uint32_t cmd = 0;
        std::memcpy(&cmd, write_buf + write_consumed, 4);
        write_consumed += 4;
        switch (cmd) {
            case BC_TRANSACTION:
            case BC_REPLY: {
                if (!need(sizeof(BinderTransactionData))) {
                    log_msg(LOG_ERROR, "virt: binder truncated transaction");
                    *errno_out = EINVAL;
                    return -1;
                }
                BinderTransactionData txn{};
                std::memcpy(&txn, write_buf + write_consumed, sizeof(txn));
                write_consumed += sizeof(txn);
                if (cmd == BC_REPLY) {
                    // A reply to an incoming transaction. Incoming
                    // delivery is not implemented yet, so a guest
                    // server should never send one; consume and warn.
                    log_msg(LOG_ERROR,
                            "virt: binder BC_REPLY with no incoming transaction (dropping)");
                    break;
                }
                const int32_t handle = (int32_t)(uint32_t)txn.target;
                // Translate flat_binder_objects in the offsets array,
                // like the kernel driver (and the vphone-oss vbinder):
                // a local object (type BINDER) published by the guest
                // gets a handle from the router; a handle object is
                // validated against the router. The translated copy is
                // what the router sees.
                std::vector<uint8_t> txn_bytes;
                bool txn_bad_object = false;
                if (txn.data_size > 0) {
                    const auto* p = reinterpret_cast<const uint8_t*>(txn.data_buffer);
                    txn_bytes.assign(p, p + txn.data_size);
                    const uint64_t n_offsets = txn.offsets_size / 4;
                    const auto* off_p =
                        reinterpret_cast<const uint32_t*>(txn.data_offsets);
                    for (uint64_t oi = 0; oi < n_offsets; ++oi) {
                        uint32_t off = 0;
                        std::memcpy(&off, off_p + oi, 4);
                        if (off + sizeof(FlatBinderObject) > txn_bytes.size()) {
                            log_msg(LOG_ERROR,
                                    "virt: binder object offset %u out of range", off);
                            txn_bad_object = true;
                            break;
                        }
                        FlatBinderObject obj{};
                        std::memcpy(&obj, txn_bytes.data() + off, sizeof(obj));
                        if (obj.type == kBinderTypeBinder ||
                            obj.type == kBinderTypeWeakBinder) {
                            if (!dom->router) {
                                txn_bad_object = true;
                                break;
                            }
                            int32_t new_handle = dom->router->registerLocalBinder(
                                obj.binder, obj.cookie);
                            if (new_handle < 0) {
                                txn_bad_object = true;
                                break;
                            }
                            obj.type = (obj.type == kBinderTypeBinder)
                                           ? kBinderTypeHandle
                                           : kBinderTypeWeakHandle;
                            obj.flags = 0x7f | 0x100;
                            obj.binder = (uint64_t)(uint32_t)new_handle;
                            obj.cookie = 0;
                            std::memcpy(txn_bytes.data() + off, &obj, sizeof(obj));
                            log_msg(LOG_DEBUG,
                                    "virt: binder local object -> handle %d", new_handle);
                        } else if (obj.type == kBinderTypeHandle ||
                                   obj.type == kBinderTypeWeakHandle) {
                            // Handle objects pass through unchanged;
                            // transact() below rejects unknown handles
                            // with BR_FAILED_REPLY.
                        } else if (obj.type == kBinderTypeFd) {
                            // No SCM_RIGHTS yet: the fd number travels
                            // as data only. Logged; not rejected.
                            log_msg(LOG_ERROR,
                                    "virt: binder fd object passed without "
                                    "SCM_RIGHTS (not implemented)");
                        } else if (obj.type != 0) {
                            log_msg(LOG_ERROR,
                                    "virt: binder unknown object type 0x%x", obj.type);
                            txn_bad_object = true;
                            break;
                        }
                    }
                }
                if (txn_bad_object) {
                    uint32_t failed = BR_FAILED_REPLY;
                    if (read_consumed + 8 > read_size) {
                        *errno_out = ENOMEM;
                        return -1;
                    }
                    uint32_t complete = BR_TRANSACTION_COMPLETE;
                    std::memcpy(read_buf + read_consumed, &complete, 4);
                    read_consumed += 4;
                    std::memcpy(read_buf + read_consumed, &failed, 4);
                    read_consumed += 4;
                    break;
                }
                Parcel data;
                if (!txn_bytes.empty()) data = Parcel(std::move(txn_bytes));
                Parcel reply;
                int32_t status = dom->channel->transact(handle, txn.code, data, &reply);
                // Reply layout in the read buffer:
                // [u32 BR_TRANSACTION_COMPLETE][u32 BR_REPLY]
                // [BinderTransactionData][reply parcel bytes]
                // The reply parcel lives inside the read buffer and
                // data_buffer points at it (absolute guest address).
                const bool one_way = (txn.flags & kTfOneWay) != 0;
                uint64_t need_read = 4;  // BR_TRANSACTION_COMPLETE
                if (!one_way) {
                    need_read += 4 + sizeof(BinderTransactionData) + reply.size();
                }
                if (read_consumed + need_read > read_size) {
                    log_msg(LOG_ERROR, "virt: binder reply (%llu bytes) exceeds read buffer",
                            (unsigned long long)need_read);
                    *errno_out = ENOMEM;
                    return -1;
                }
                uint32_t complete = BR_TRANSACTION_COMPLETE;
                std::memcpy(read_buf + read_consumed, &complete, 4);
                read_consumed += 4;
                if (status != 0) {
                    // The driver answers an undeliverable transaction
                    // with BR_FAILED_REPLY (no transaction data).
                    uint32_t failed = BR_FAILED_REPLY;
                    if (read_consumed + 4 > read_size) {
                        *errno_out = ENOMEM;
                        return -1;
                    }
                    std::memcpy(read_buf + read_consumed, &failed, 4);
                    read_consumed += 4;
                    log_msg(LOG_ERROR, "virt: binder transact handle=%d code=%u failed (%d)",
                            handle, txn.code, status);
                    break;
                }
                if (one_way) break;
                uint32_t br_reply = BR_REPLY;
                std::memcpy(read_buf + read_consumed, &br_reply, 4);
                read_consumed += 4;
                BinderTransactionData rtxn{};
                rtxn.target = (uint64_t)(uint32_t)handle;
                rtxn.cookie = 0;
                rtxn.code = txn.code;
                rtxn.flags = 0;
                rtxn.sender_pid = 0;
                rtxn.sender_euid = 0;
                rtxn.data_size = reply.size();
                rtxn.offsets_size = 0;
                rtxn.data_buffer = (uint64_t)(read_buf + read_consumed +
                                              sizeof(BinderTransactionData));
                rtxn.data_offsets = 0;
                std::memcpy(read_buf + read_consumed, &rtxn, sizeof(rtxn));
                read_consumed += sizeof(rtxn);
                if (!reply.data().empty()) {
                    std::memcpy(read_buf + read_consumed, reply.data().data(),
                                reply.data().size());
                    read_consumed += reply.data().size();
                }
                break;
            }
            case BC_FREE_BUFFER: {
                if (!need(8)) {
                    *errno_out = EINVAL;
                    return -1;
                }
                write_consumed += 8;  // buffer pointer; nothing tracked yet
                break;
            }
            case BC_INCREFS:
            case BC_ACQUIRE:
            case BC_RELEASE:
            case BC_DECREFS: {
                if (!need(4)) {
                    *errno_out = EINVAL;
                    return -1;
                }
                uint32_t ref_handle = 0;
                std::memcpy(&ref_handle, write_buf + write_consumed, 4);
                write_consumed += 4;
                // Reference counting, tracked in the router (adapted
                // from the vphone-oss vbinder node/ref tables). The
                // context manager (handle 0) is always valid.
                if (dom->router) {
                    const bool strong =
                        (cmd == BC_ACQUIRE || cmd == BC_RELEASE);
                    bool ok = false;
                    if (cmd == BC_ACQUIRE || cmd == BC_INCREFS) {
                        ok = dom->router->acquireRef((int32_t)ref_handle, strong);
                    } else {
                        ok = dom->router->releaseRef((int32_t)ref_handle, strong);
                    }
                    if (!ok) {
                        log_msg(LOG_ERROR,
                                "virt: binder ref op cmd=0x%x handle=%u rejected",
                                cmd, ref_handle);
                        *errno_out = EINVAL;
                        return -1;
                    }
                }
                break;
            }
            case BC_ACQUIRE_RESULT: {
                if (!need(4)) {
                    *errno_out = EINVAL;
                    return -1;
                }
                write_consumed += 4;
                break;
            }
            case BC_INCREFS_DONE:
            case BC_ACQUIRE_DONE: {
                if (!need(kSizePtrCookie)) {
                    *errno_out = EINVAL;
                    return -1;
                }
                write_consumed += kSizePtrCookie;
                break;
            }
            case BC_ATTEMPT_ACQUIRE: {
                if (!need(kSizePriDesc)) {
                    *errno_out = EINVAL;
                    return -1;
                }
                write_consumed += kSizePriDesc;
                break;
            }
            case BC_REGISTER_LOOPER:
            case BC_ENTER_LOOPER:
            case BC_EXIT_LOOPER: {
                if (cmd == BC_ENTER_LOOPER) {
                    std::lock_guard<std::mutex> lock(mu_);
                    for (auto& kv : fds_) {
                        if (kv.second.host_fd == vfd.host_fd) {
                            kv.second.binder_looper_entered = true;
                            break;
                        }
                    }
                }
                break;
            }
            case BC_REQUEST_DEATH_NOTIFICATION:
            case BC_CLEAR_DEATH_NOTIFICATION: {
                if (!need(kSizeHandleCookie)) {
                    *errno_out = EINVAL;
                    return -1;
                }
                uint32_t dn_handle = 0;
                uint64_t dn_cookie = 0;
                std::memcpy(&dn_handle, write_buf + write_consumed, 4);
                std::memcpy(&dn_cookie, write_buf + write_consumed + 4, 8);
                write_consumed += kSizeHandleCookie;
                if (dom->router) {
                    bool ok = false;
                    if (cmd == BC_REQUEST_DEATH_NOTIFICATION) {
                        ok = dom->router->requestDeathNotification(
                            (int32_t)dn_handle, dn_cookie);
                    } else {
                        ok = dom->router->clearDeathNotification(
                            (int32_t)dn_handle, dn_cookie);
                    }
                    if (!ok) {
                        log_msg(LOG_ERROR,
                                "virt: binder death notification cmd=0x%x "
                                "handle=%u rejected",
                                cmd, dn_handle);
                        *errno_out = EINVAL;
                        return -1;
                    }
                }
                break;
            }
            case BC_DEAD_BINDER_DONE: {
                if (!need(8)) {
                    *errno_out = EINVAL;
                    return -1;
                }
                write_consumed += 8;
                break;
            }
            default:
                log_msg(LOG_ERROR, "virt: binder unknown command 0x%x", cmd);
                *errno_out = EINVAL;
                return -1;
        }
    }
    // Deliver queued death notifications (BR_DEAD_BINDER + cookie)
    // for handles whose last strong ref was released.
    if (dom->router) {
        auto dead = dom->router->takeDeadBinderEvents();
        for (const auto& ev : dead) {
            if (read_consumed + 12 > read_size) break;  // no room; drop (logged)
            uint32_t br_dead = BR_DEAD_BINDER;
            std::memcpy(read_buf + read_consumed, &br_dead, 4);
            read_consumed += 4;
            uint64_t cookie = ev.second;
            std::memcpy(read_buf + read_consumed, &cookie, 8);
            read_consumed += 8;
            log_msg(LOG_INFO, "virt: binder BR_DEAD_BINDER handle=%d cookie=%llu",
                    ev.first, (unsigned long long)cookie);
        }
    }
    bwr->write_consumed = write_consumed;
    bwr->read_consumed = read_consumed;
    if (read_consumed == 0 && write_consumed == 0) {
        // Pure read with no incoming work (a looper waiting). Sleep
        // briefly instead of returning immediately, or the thread
        // spins at 100% CPU re-issuing empty reads.
        std::this_thread::sleep_for(std::chrono::milliseconds(kEmptyBinderReadSleepMs));
    }
    return 0;
}

// ---- Ashmem ioctls --------------------------------------------------
// Return-value semantics follow the kernel driver: GET_SIZE,
// GET_PROT_MASK and GET_PIN_STATUS return the value as the ioctl
// return value (not via the pointer); PIN/UNPIN return
// ASHMEM_NOT_PURGED (0).

int VirtualDeviceManager::handle_ashmem_ioctl(VirtFd& vfd, unsigned long request, void* arg,
                                              int* errno_out) {
    if (request == ASHMEM_SET_NAME) {
        if (!arg) {
            *errno_out = EINVAL;
            return -1;
        }
        char name[kAshmemNameLen];
        std::memcpy(name, arg, kAshmemNameLen);
        name[kAshmemNameLen - 1] = '\0';
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& kv : fds_) {
            if (kv.second.host_fd == vfd.host_fd) {
                kv.second.ashmem_name = name;
                break;
            }
        }
        return 0;
    }
    if (request == ASHMEM_GET_NAME) {
        if (!arg) {
            *errno_out = EINVAL;
            return -1;
        }
        char name[kAshmemNameLen] = "";
        {
            std::lock_guard<std::mutex> lock(mu_);
            for (auto& kv : fds_) {
                if (kv.second.host_fd == vfd.host_fd) {
                    std::strncpy(name, kv.second.ashmem_name.c_str(), kAshmemNameLen - 1);
                    break;
                }
            }
        }
        std::memcpy(arg, name, kAshmemNameLen);
        return 0;
    }
    if (request == ASHMEM_SET_SIZE) {
        if (!arg) {
            *errno_out = EINVAL;
            return -1;
        }
        size_t sz = *static_cast<size_t*>(arg);
        if (::ftruncate(vfd.host_fd, (off_t)sz) != 0) {
            *errno_out = errno;
            return -1;
        }
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& kv : fds_) {
            if (kv.second.host_fd == vfd.host_fd) {
                kv.second.ashmem_size = sz;
                break;
            }
        }
        return 0;
    }
    if (request == ASHMEM_GET_SIZE) {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& kv : fds_) {
            if (kv.second.host_fd == vfd.host_fd) return (int)kv.second.ashmem_size;
        }
        return 0;
    }
    if (request == ASHMEM_SET_PROT_MASK) {
        if (!arg) {
            *errno_out = EINVAL;
            return -1;
        }
        unsigned long mask = *static_cast<unsigned long*>(arg);
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& kv : fds_) {
            if (kv.second.host_fd == vfd.host_fd) {
                kv.second.ashmem_prot_mask = mask;
                break;
            }
        }
        return 0;
    }
    if (request == ASHMEM_GET_PROT_MASK) {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& kv : fds_) {
            if (kv.second.host_fd == vfd.host_fd) return (int)kv.second.ashmem_prot_mask;
        }
        return 0x7;
    }
    if (request == ASHMEM_PIN || request == ASHMEM_UNPIN) {
        return 0;  // ASHMEM_NOT_PURGED; pinning is a no-op on memfd
    }
    if (request == ASHMEM_GET_PIN_STATUS) {
        return 1;  // ASHMEM_IS_PINNED
    }
    if (request == ASHMEM_PURGE_ALL_CACHES) {
        return 0;
    }
    *errno_out = ENOTTY;
    return -1;
}

bool VirtualDeviceManager::ioctl_virtual(int fd, unsigned long request, void* arg, int* ret_out,
                                         int* errno_out) {
    VirtFd vfd;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = fds_.find(fd);
        if (it == fds_.end()) return false;
        vfd = it->second;
    }
    int rc = -1;
    switch (vfd.kind) {
        case VirtFdKind::kBinder:
        case VirtFdKind::kHwBinder:
        case VirtFdKind::kVndBinder:
            rc = handle_binder_ioctl(vfd, request, arg, errno_out);
            break;
        case VirtFdKind::kAshmem: rc = handle_ashmem_ioctl(vfd, request, arg, errno_out); break;
        case VirtFdKind::kProperties:
            *errno_out = ENOTTY;
            rc = -1;
            break;
    }
    *ret_out = rc;
    return true;
}

// ---- GuestInterposition ---------------------------------------------

GuestInterposition::GuestInterposition() = default;

GuestInterposition::~GuestInterposition() {
    binder_channel_.stop();
    hw_channel_.stop();
    vnd_channel_.stop();
    if (g_active_manager == &vdev_) g_active_manager = nullptr;
}

bool GuestInterposition::init(const std::string& build_prop_path) {
    props_.set_defaults();
    if (!build_prop_path.empty()) {
        if (props_.load_build_prop(build_prop_path)) {
            log_msg(LOG_INFO, "virt: seeded %zu properties from %s", props_.size(),
                    build_prop_path.c_str());
        } else {
            log_msg(LOG_INFO, "virt: no build.prop at %s, using defaults", build_prop_path.c_str());
        }
    }
    if (!binder_channel_.ok() || !hw_channel_.ok() || !vnd_channel_.ok()) {
        log_msg(LOG_ERROR, "virt: binder channel socketpair failed");
        return false;
    }
    binder_channel_.start(&binder_router_);
    hw_channel_.start(&hw_router_);
    vnd_channel_.start(&vnd_router_);
    vdev_.attach_binder_domain(VirtFdKind::kBinder, &binder_router_, &binder_channel_);
    vdev_.attach_binder_domain(VirtFdKind::kHwBinder, &hw_router_, &hw_channel_);
    vdev_.attach_binder_domain(VirtFdKind::kVndBinder, &vnd_router_, &vnd_channel_);
    vdev_.set_property_store(&props_);
    // Virtual filesystem (M2.4): synthetic /proc, /sys, /dev for the
    // guest. Identity is the guest init's (pid 1, system uid); the
    // package/process names are synthetic — the guest must never
    // observe a host package name.
    GuestIdentity gid;
    gid.pid = 1;
    gid.uid = 10000;
    gid.gid = 10000;
    gid.package_name = "";
    gid.process_name = "app_process";
    vfs_.init(gid);
    vdev_.set_virtual_fs(&vfs_);
    g_active_manager = &vdev_;
    return true;
}

void GuestInterposition::set_rootfs(const std::string& rootfs) {
    vdev_.set_rootfs_prefix(rootfs);
}

// ---- Thread-pointer guard for hook functions ------------------------
// Hook code is host-libc code (std::string, std::map, malloc, mutex)
// but a hook is entered through the guest's PLT, with the guest's
// thread pointer. Host-libc calls read TLS state (malloc tcache,
// locale, errno) through the thread pointer, so a hook must run its
// own logic with the HOST thread pointer and hand the guest's back
// before returning to guest code, before setting the guest's errno,
// and before calling through to a real guest-libc function. When no
// hooked fork has happened (plain host context, e.g. the
// load_library tests) the saved host pointer is 0 and the guard is
// a no-op. Nested guards are safe: if the thread pointer already
// equals the host's, the inner guard does not switch.
class HostTpGuard {
public:
    HostTpGuard() { acquire(); }
    void acquire() {
        if (active_) return;
        uintptr_t host = host_thread_pointer_saved();
        if (host == 0) return;
        saved_ = read_thread_pointer();
        if (saved_ != host) {
            write_thread_pointer(host);
            active_ = true;
        }
    }
    // Switch back to the thread pointer the hook was entered with
    // (the guest's). Idempotent; the destructor restores too.
    void restore() {
        if (active_) {
            write_thread_pointer(saved_);
            active_ = false;
        }
    }
    ~HostTpGuard() { restore(); }
    HostTpGuard(const HostTpGuard&) = delete;
    HostTpGuard& operator=(const HostTpGuard&) = delete;

private:
    uintptr_t saved_ = 0;
    bool active_ = false;
};

// ---- Hook functions -------------------------------------------------

void set_active_manager(VirtualDeviceManager* mgr) { g_active_manager = mgr; }
VirtualDeviceManager* active_manager() { return g_active_manager; }

int guest_open_hook(const char* path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    HostTpGuard tp;
    if (g_active_manager && path) {
        int fd = -1;
        if (g_active_manager->open_virtual(path, flags, mode, &fd)) {
            int err = errno;  // host errno, captured before switching back
            tp.restore();
            if (fd < 0) set_guest_errno(err ? err : ENODEV);
            return fd;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_open(path, flags, mode);
}

int guest_openat_hook(int dirfd, const char* path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    HostTpGuard tp;
    if (g_active_manager && path) {
        int fd = -1;
        if (g_active_manager->openat_virtual(dirfd, path, flags, mode, &fd)) {
            int err = errno;
            tp.restore();
            if (fd < 0) set_guest_errno(err ? err : ENODEV);
            return fd;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_openat(dirfd, path, flags, mode);
}

int guest_ioctl_hook(int fd, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void* arg = va_arg(ap, void*);
    va_end(ap);
    HostTpGuard tp;
    if (g_active_manager) {
        int ret = -1;
        int err = 0;
        if (g_active_manager->ioctl_virtual(fd, request, arg, &ret, &err)) {
            tp.restore();
            if (ret < 0) set_guest_errno(err ? err : ENOTTY);
            return ret;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_ioctl(fd, request, arg);
}

void* guest_mmap_hook(void* addr, size_t length, int prot, int flags, int fd, off_t offset) {
    HostTpGuard tp;
    if (g_active_manager) {
        void* ret = nullptr;
        int err = 0;
        if (g_active_manager->mmap_virtual(addr, length, prot, flags, fd, offset, &ret, &err)) {
            tp.restore();
            if (ret == MAP_FAILED) set_guest_errno(err ? err : ENOMEM);
            return ret;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_mmap(addr, length, prot, flags, fd, offset);
}

int guest_close_hook(int fd) {
    HostTpGuard tp;
    if (g_active_manager && g_active_manager->close_virtual(fd)) {
        tp.restore();
        return 0;
    }
    tp.restore();
    return VirtualDeviceManager::real_close(fd);
}

ssize_t guest_read_hook(int fd, void* buf, size_t n) {
    HostTpGuard tp;
    if (g_active_manager) {
        ssize_t ret = -1;
        int err = 0;
        if (g_active_manager->read_virtual(fd, buf, n, &ret, &err)) {
            tp.restore();
            if (ret < 0) set_guest_errno(err ? err : EIO);
            return ret;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_read(fd, buf, n);
}

ssize_t guest_write_hook(int fd, const void* buf, size_t n) {
    HostTpGuard tp;
    if (g_active_manager) {
        ssize_t ret = -1;
        int err = 0;
        if (g_active_manager->write_virtual(fd, buf, n, &ret, &err)) {
            tp.restore();
            if (ret < 0) set_guest_errno(err ? err : EIO);
            return ret;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_write(fd, buf, n);
}

off_t guest_lseek_hook(int fd, off_t off, int whence) {
    HostTpGuard tp;
    if (g_active_manager) {
        off_t ret = -1;
        int err = 0;
        if (g_active_manager->lseek_virtual(fd, off, whence, &ret, &err)) {
            tp.restore();
            if (ret < 0) set_guest_errno(err ? err : EINVAL);
            return ret;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_lseek(fd, off, whence);
}

ssize_t guest_readlink_hook(const char* path, char* buf, size_t cap) {
    HostTpGuard tp;
    if (g_active_manager && path) {
        ssize_t ret = -1;
        int err = 0;
        if (g_active_manager->readlink_virtual(path, buf, cap, &ret, &err)) {
            tp.restore();
            if (ret < 0) set_guest_errno(err ? err : EINVAL);
            return ret;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_readlink(path, buf, cap);
}

ssize_t guest_readlinkat_hook(int dirfd, const char* path, char* buf, size_t cap) {
    HostTpGuard tp;
    // Only absolute paths can name a virtual node; relative ones
    // (and dirfd-relative lookups) go to the real readlinkat.
    if (g_active_manager && path && path[0] == '/') {
        ssize_t ret = -1;
        int err = 0;
        if (g_active_manager->readlink_virtual(path, buf, cap, &ret, &err)) {
            tp.restore();
            if (ret < 0) set_guest_errno(err ? err : EINVAL);
            return ret;
        }
    }
    tp.restore();
    return VirtualDeviceManager::real_readlinkat(dirfd, path, buf, cap);
}

long guest_syscall_hook(long nr, ...) {
    va_list ap;
    va_start(ap, nr);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);
    HostTpGuard tp;
    if (g_active_manager) {
#if defined(SYS_openat)
        if (nr == SYS_openat) {
            int fd = -1;
            if (g_active_manager->openat_virtual((int)a1, (const char*)a2, (int)a3,
                                                  (mode_t)a4, &fd)) {
                int err = errno;
                tp.restore();
                if (fd < 0) set_guest_errno(err ? err : ENODEV);
                return fd;
            }
        }
#endif
#if defined(SYS_open)
        if (nr == SYS_open) {
            int fd = -1;
            if (g_active_manager->open_virtual((const char*)a1, (int)a2, (mode_t)a3, &fd)) {
                int err = errno;
                tp.restore();
                if (fd < 0) set_guest_errno(err ? err : ENODEV);
                return fd;
            }
        }
#endif
        if (nr == SYS_ioctl) {
            int ret = -1;
            int err = 0;
            if (g_active_manager->ioctl_virtual((int)a1, (unsigned long)a2, (void*)a3, &ret,
                                                 &err)) {
                tp.restore();
                if (ret < 0) set_guest_errno(err ? err : ENOTTY);
                return ret;
            }
        }
#if defined(SYS_mmap)
        if (nr == SYS_mmap) {
            void* ret = nullptr;
            int err = 0;
            if (g_active_manager->mmap_virtual((void*)a1, (size_t)a2, (int)a3, (int)a4,
                                                (int)a5, (off_t)a6, &ret, &err)) {
                tp.restore();
                if (ret == MAP_FAILED) set_guest_errno(err ? err : ENOMEM);
                return (long)ret;
            }
        }
#endif
    }
    tp.restore();
    return VirtualDeviceManager::real_syscall(nr, a1, a2, a3, a4, a5, a6);
}

int guest_system_property_get_hook(const char* name, char* value) {
    // Bionic semantics (system_properties.cpp SystemProperties::Get):
    // length of the value, 0 (and value[0] = 0) when absent.
    if (value) value[0] = 0;
    if (!name || !value) return 0;
    HostTpGuard tp;
    VirtualDeviceManager* mgr = g_active_manager;
    if (!mgr || !mgr->property_store()) return 0;
    std::string v = mgr->property_store()->get(name);
    if (v.empty()) return 0;
    size_t n = v.size() < kPropValueMax - 1 ? v.size() : kPropValueMax - 1;
    std::memcpy(value, v.data(), n);
    value[n] = 0;
    return (int)n;
}

int guest_system_property_read_hook(const void* pi, char* name, char* value) {
    if (!pi || !value) return -1;
    const auto* info = static_cast<const FakePropInfo*>(pi);
    // Layout is the AOSP 10 prop_info layout, so this also reads real
    // guest prop_info pointers correctly.
    uint32_t len = info->serial >> 24;
    if (len >= kPropValueMax) return -1;
    if (name) {
        std::strncpy(name, info->name, kPropNameMax - 1);
        name[kPropNameMax - 1] = 0;
    }
    std::memcpy(value, info->value, len);
    value[len] = 0;
    return (int)len;
}

const void* guest_system_property_find_hook(const char* name) {
    if (!name) return nullptr;
    HostTpGuard tp;
    VirtualDeviceManager* mgr = g_active_manager;
    if (!mgr || !mgr->property_store()) return nullptr;
    std::string v = mgr->property_store()->get(name);
    if (v.empty()) return nullptr;
    // Owned by the manager for the life of the guest (kept alive so
    // pointers handed to foreach callbacks never dangle).
    size_t total = sizeof(FakePropInfo) + std::strlen(name) + 1;
    auto* info = static_cast<FakePropInfo*>(std::malloc(total));
    if (!info) return nullptr;
    std::memset(info, 0, total);
    info->serial = (uint32_t)((v.size() << 24) | 1u);
    std::memcpy(info->value, v.data(), v.size());
    std::memcpy(info->name, name, std::strlen(name));
    {
        // Leak-by-design for the guest lifetime: freeing a prop_info
        // while guest code may still hold it would be a use-after-free.
        static std::mutex fake_mu;
        static std::vector<void*> fake_props;
        std::lock_guard<std::mutex> lock(fake_mu);
        fake_props.push_back(info);
    }
    return info;
}

int guest_system_property_foreach_hook(void (*fn)(const void* pi, void* cookie), void* cookie) {
    if (!fn) return -1;
    HostTpGuard tp;
    VirtualDeviceManager* mgr = g_active_manager;
    if (!mgr || !mgr->property_store()) return 0;
    // Snapshot the names under the host TP, then invoke the guest
    // callback with the guest TP (it is guest code and may call
    // guest-libc functions).
    std::vector<std::string> names;
    for (const auto& kv : mgr->property_store()->all()) names.push_back(kv.first);
    for (const std::string& name : names) {
        const void* pi = guest_system_property_find_hook(name.c_str());
        tp.restore();
        if (pi) fn(pi, cookie);
        tp.acquire();
    }
    return 0;
}

// ---- GOT patching ---------------------------------------------------

namespace {

// One intercepted PLT symbol: the hook replacement and where to save
// the first-seen original address. original_name is the symbol to
// resolve the original as; it differs from name for the fortify
// wrappers (__open_2 is open called with two arguments, so its
// original is plain open — resolving "__open_2" would save a
// different function and trip the two-originals warning).
struct GotHookEntry {
    const char* name;
    void* replacement;
    void** original_out;
    const char* original_name;
};

GotHookEntry g_hook_table[] = {
    {"open", (void*)guest_open_hook, (void**)&g_real_open, "open"},
    {"open64", (void*)guest_open_hook, (void**)&g_real_open64, "open64"},
    {"openat", (void*)guest_openat_hook, (void**)&g_real_openat, "openat"},
    {"openat64", (void*)guest_openat_hook, (void**)&g_real_openat64, "openat64"},
    // glibc and bionic _FORTIFY_SOURCE redirect the 2-argument
    // open/openat calls to these wrappers (Ubuntu GCC enables fortify
    // by default, and bionic fortifies the same way), so a guest built
    // with fortify calls __open_2, not open. Same hook: the wrapper
    // takes (path, flags) with no mode, exactly what guest_open_hook
    // reads when O_CREAT is clear.
    {"__open_2", (void*)guest_open_hook, (void**)&g_real_open, "open"},
    {"__open64_2", (void*)guest_open_hook, (void**)&g_real_open64, "open64"},
    {"__openat_2", (void*)guest_openat_hook, (void**)&g_real_openat, "openat"},
    {"__openat64_2", (void*)guest_openat_hook, (void**)&g_real_openat64, "openat64"},
    {"ioctl", (void*)guest_ioctl_hook, (void**)&g_real_ioctl, "ioctl"},
    {"mmap", (void*)guest_mmap_hook, (void**)&g_real_mmap, "mmap"},
    {"mmap64", (void*)guest_mmap_hook, (void**)&g_real_mmap64, "mmap64"},
    {"close", (void*)guest_close_hook, (void**)&g_real_close, "close"},
    // Virtual-fs reads/writes: only virtual fds (>= 0x40000000) are
    // diverted; everything else falls through to the real function.
    {"read", (void*)guest_read_hook, (void**)&g_real_read, "read"},
    {"write", (void*)guest_write_hook, (void**)&g_real_write, "write"},
    {"lseek", (void*)guest_lseek_hook, (void**)&g_real_lseek, "lseek"},
    {"readlink", (void*)guest_readlink_hook, (void**)&g_real_readlink, "readlink"},
    {"readlinkat", (void*)guest_readlinkat_hook, (void**)&g_real_readlinkat, "readlinkat"},
    {"syscall", (void*)guest_syscall_hook, (void**)&g_real_syscall, "syscall"},
    {"__system_property_get", (void*)guest_system_property_get_hook, nullptr, nullptr},
    {"__system_property_read", (void*)guest_system_property_read_hook, nullptr, nullptr},
    {"__system_property_find", (void*)guest_system_property_find_hook, nullptr, nullptr},
    {"__system_property_foreach", (void*)guest_system_property_foreach_hook, nullptr, nullptr},
};

const GotHookEntry* find_hook(const char* name) {
    for (const auto& e : g_hook_table) {
        if (std::strcmp(e.name, name) == 0) return &e;
    }
    return nullptr;
}

#if defined(__aarch64__)
constexpr uint32_t kRelocGlobDat = R_AARCH64_GLOB_DAT;
constexpr uint32_t kRelocJumpSlot = R_AARCH64_JUMP_SLOT;
#elif defined(__x86_64__)
constexpr uint32_t kRelocGlobDat = R_X86_64_GLOB_DAT;
constexpr uint32_t kRelocJumpSlot = R_X86_64_JUMP_SLOT;
#else
constexpr uint32_t kRelocGlobDat = 0;
constexpr uint32_t kRelocJumpSlot = 0;
#endif

// Resolve a symbol name across every image we know about. The
// caller-supplied maps-scanned images are searched FIRST: in the
// hooked child they are the guest's own mappings, while the loader
// registry can hold host libraries (e.g. the host libc pulled in by
// load_library's dlopen fallback) whose functions use the host's
// TLS layout. Falling back to the registry only covers symbols no
// maps-scanned image defines (the load_library path passes an empty
// list, so it is registry-only there, unchanged).
uintptr_t resolve_symbol_everywhere(const char* name,
                                   const std::vector<LoadedImage>& extra_images) {
    for (const LoadedImage& img : extra_images) {
        uintptr_t addr = lookup_symbol(img, name);
        if (addr) return addr;
    }
    for (const LoadedImage* img : registered_images()) {
        uintptr_t addr = lookup_symbol(*img, name);
        if (addr) return addr;
    }
    return 0;
}

// Patch the GOT slots of one image. extra_images is the maps-scanned
// list (for lazy-binding resolution); may be empty.
bool patch_image_got(const LoadedImage& img, const std::vector<LoadedImage>& extra_images,
                     int* patched_out) {
    if (!img.dynsym || !img.dynstr) return true;
    const size_t page_size = (size_t)::sysconf(_SC_PAGESIZE);
    int patched = 0;
    // Rescan the RELA ranges, mprotecting each GOT page writable on
    // demand (the guest linker applies RELRO after relocation, so GOT
    // pages are usually read-only by the time the shim runs) and
    // restoring the original protection afterwards.
    auto apply_range = [&](uintptr_t rela_addr, size_t rela_bytes) {
        if (!rela_addr || rela_bytes == 0) return;
        const size_t entsize = img.rela_entsize ? img.rela_entsize : sizeof(Elf64_Rela);
        const auto* symtab = reinterpret_cast<const Elf64_Sym*>(img.dynsym);
        const char* strtab = reinterpret_cast<const char*>(img.dynstr);
        for (size_t off = 0; off + entsize <= rela_bytes; off += entsize) {
            const auto* r = reinterpret_cast<const Elf64_Rela*>(rela_addr + off);
            const uint32_t type = (uint32_t)ELF64_R_TYPE(r->r_info);
            if (type != kRelocGlobDat && type != kRelocJumpSlot) continue;
            const uint32_t sym = (uint32_t)ELF64_R_SYM(r->r_info);
            if (sym == 0 || sym >= img.sym_count) continue;
            const char* sym_name = strtab + symtab[sym].st_name;
            const GotHookEntry* hook = find_hook(sym_name);
            if (!hook) continue;
            auto* slot = reinterpret_cast<uintptr_t*>(img.load_bias + r->r_offset);
            if (*slot == (uintptr_t)hook->replacement) continue;
            uintptr_t orig = resolve_symbol_everywhere(
                hook->original_name ? hook->original_name : sym_name, extra_images);
            if (orig == 0 && extra_images.empty()) {
                // Load_library path only: the symbol lives in the host
                // libc, which the loader registry does not contain.
                // dlsym resolves the plain name, so a __open_2 slot
                // gets plain open instead of the wrapper's PLT
                // address (which tripped the two-originals warning).
                // In the process-scan path extra_images is non-empty
                // and the *slot fallback below is preferred: the slot
                // holds the guest linker's resolved address.
                const char* oname = hook->original_name ? hook->original_name : sym_name;
                void* host_sym = ::dlsym(RTLD_DEFAULT, oname);
                if (host_sym) orig = (uintptr_t)host_sym;
            }
            if (orig == 0) orig = *slot;
            if (hook->original_out) {
                if (*hook->original_out == nullptr) {
                    *hook->original_out = (void*)orig;
                } else if (*hook->original_out != (void*)orig) {
                    log_msg(LOG_ERROR,
                            "virt: %s resolved to two different originals "
                            "(0x%lx vs 0x%lx); keeping the first",
                            sym_name, (unsigned long)(uintptr_t)*hook->original_out,
                            (unsigned long)orig);
                }
            }
            uintptr_t page = page_align_down((uintptr_t)slot, page_size);
            int prot = page_prot(page);
            bool made_writable = false;
            if (prot >= 0 && !(prot & PROT_WRITE)) {
                if (::mprotect(reinterpret_cast<void*>(page), page_size,
                               prot | PROT_WRITE) == 0) {
                    made_writable = true;
                } else {
                    log_msg(LOG_ERROR, "virt: cannot make GOT page writable at 0x%lx (%s)",
                            (unsigned long)page, std::strerror(errno));
                    continue;
                }
            }
            *slot = (uintptr_t)hook->replacement;
            if (made_writable) {
                if (::mprotect(reinterpret_cast<void*>(page), page_size, prot) != 0) {
                    log_msg(LOG_ERROR, "virt: cannot restore GOT page prot at 0x%lx", 
                            (unsigned long)page);
                }
            }
            ++patched;
            log_msg(LOG_DEBUG, "virt: hooked %s in %s (slot 0x%lx, orig 0x%lx)",
                    sym_name, img.path.c_str(), (unsigned long)(uintptr_t)slot,
                    (unsigned long)orig);
        }
    };
    apply_range(img.rela, img.rela_size);
    if (img.jmprel && (img.jmprel < img.rela || img.jmprel >= img.rela + img.rela_size)) {
        apply_range(img.jmprel, img.jmprel_size);
    }
    if (patched_out) *patched_out += patched;
    return true;
}

// Count dynamic symbols of an in-memory image via DT_HASH/DT_GNU_HASH
// (same walk as the loader's parse_dynamic).
size_t dynsym_count_from_memory(uintptr_t gnu_hash, uintptr_t hash) {
    if (hash) {
        return *reinterpret_cast<const uint32_t*>(hash + 4);  // DT_HASH nchain
    }
    if (gnu_hash) {
        const uint32_t nbuckets = *reinterpret_cast<const uint32_t*>(gnu_hash);
        const uint32_t symoffset = *reinterpret_cast<const uint32_t*>(gnu_hash + 4);
        const uint32_t bloom_size = *reinterpret_cast<const uint32_t*>(gnu_hash + 8);
        const auto* buckets = reinterpret_cast<const uint32_t*>(
            gnu_hash + 16 + (uintptr_t)bloom_size * 8);
        const auto* chains = buckets + nbuckets;
        uint32_t max_sym = symoffset;
        for (uint32_t b = 0; b < nbuckets; ++b) {
            uint32_t idx = buckets[b];
            if (idx == 0) continue;
            uint32_t j = idx;
            while (true) {
                uint32_t h = chains[j - symoffset];
                if (h & 1) break;
                ++j;
                if (j - symoffset > 1u << 20) break;
            }
            if (j + 1 > max_sym) max_sym = j + 1;
        }
        return max_sym;
    }
    return 0;
}

// Build a LoadedImage view of an ELF object already mapped in this
// process, from its in-memory headers. Returns false when the mapping
// is not a usable ELF64 dynamic object.
bool image_from_memory(const std::string& path, uintptr_t base, LoadedImage* out) {
    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(base);
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) return false;
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) return false;
    if (ehdr->e_type != ET_DYN && ehdr->e_type != ET_EXEC) return false;
    const size_t page_size = (size_t)::sysconf(_SC_PAGESIZE);
    const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(base + ehdr->e_phoff);
    uintptr_t min_vaddr = UINTPTR_MAX;
    uintptr_t max_vaddr_end = 0;
    const Elf64_Phdr* dyn_phdr = nullptr;
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD) {
            min_vaddr = std::min(min_vaddr, page_align_down(phdrs[i].p_vaddr, page_size));
            max_vaddr_end = std::max(
                max_vaddr_end,
                page_align_up(phdrs[i].p_vaddr + phdrs[i].p_memsz, page_size));
        } else if (phdrs[i].p_type == PT_DYNAMIC) {
            dyn_phdr = &phdrs[i];
        }
    }
    if (min_vaddr == UINTPTR_MAX || !dyn_phdr) return false;
    const uintptr_t load_bias = base - min_vaddr;
    const bool img_trace = ::getenv("GUEST_VIRT_TRACE") != nullptr;
    if (img_trace) {
        std::fprintf(stderr,
                     "[virt-trace]   image %s base=0x%lx phoff=0x%lx min_vaddr=0x%lx "
                     "load_bias=0x%lx dyn_vaddr=0x%lx\n",
                     path.c_str(), (unsigned long)base,
                     (unsigned long)ehdr->e_phoff, (unsigned long)min_vaddr,
                     (unsigned long)load_bias, (unsigned long)dyn_phdr->p_vaddr);
    }
    out->path = path;
    out->base = base;
    out->load_bias = load_bias;
    out->entry = ehdr->e_entry ? load_bias + ehdr->e_entry : 0;
    out->phdr = load_bias + ehdr->e_phoff;
    out->phnum = (size_t)ehdr->e_phnum;
    out->phentsize = (size_t)ehdr->e_phentsize;
    out->ok = true;
    uintptr_t hash = 0, gnu_hash = 0;
    const auto* d = reinterpret_cast<const Elf64_Dyn*>(load_bias + dyn_phdr->p_vaddr);
    size_t count = dyn_phdr->p_filesz / sizeof(Elf64_Dyn);
    // The guest linker rewrites the address tags of a loaded image's
    // .dynamic to absolute addresses (load_bias + vaddr) while it
    // relocates it, but leaves size/count tags relative. A pristine
    // (not yet relocated) image still holds relative vaddrs. Tell
    // them apart by range: an absolute tag already points inside
    // this image's mapping, a relative one is a small vaddr below
    // the mapping. Without this, load_bias is added twice and every
    // table pointer lands in unmapped memory.
    const uintptr_t map_end = base + (max_vaddr_end - min_vaddr);
    auto dyn_addr = [&](uintptr_t v) -> uintptr_t {
        if (v == 0) return 0;
        if (v >= base && v < map_end) return v;  // already absolute
        return load_bias + v;                    // relative vaddr
    };
    for (size_t i = 0; i < count; ++i) {
        switch (d[i].d_tag) {
            case DT_STRTAB: out->dynstr = dyn_addr((uintptr_t)d[i].d_un.d_ptr); break;
            case DT_SYMTAB: out->dynsym = dyn_addr((uintptr_t)d[i].d_un.d_ptr); break;
            case DT_RELA: out->rela = dyn_addr((uintptr_t)d[i].d_un.d_ptr); break;
            case DT_RELASZ: out->rela_size = (size_t)d[i].d_un.d_val; break;
            case DT_RELAENT: out->rela_entsize = (size_t)d[i].d_un.d_val; break;
            case DT_JMPREL: out->jmprel = dyn_addr((uintptr_t)d[i].d_un.d_ptr); break;
            case DT_PLTRELSZ: out->jmprel_size = (size_t)d[i].d_un.d_val; break;
            case DT_HASH: hash = dyn_addr((uintptr_t)d[i].d_un.d_ptr); break;
            case DT_GNU_HASH: gnu_hash = dyn_addr((uintptr_t)d[i].d_un.d_ptr); break;
            default: break;
        }
    }
    out->sym_count = dynsym_count_from_memory(gnu_hash, hash);
    return true;
}

}  // namespace

bool install_interposition_hooks() {
    if (!g_active_manager) {
        log_msg(LOG_ERROR, "virt: install_interposition_hooks with no active manager");
        return false;
    }
    std::vector<LoadedImage> empty;
    int patched = 0;
    for (const LoadedImage* img : registered_images()) {
        patch_image_got(*img, empty, &patched);
    }
    log_msg(LOG_INFO, "virt: hooked %d GOT slots in %zu loader-registered images", patched,
            registered_images().size());
    return true;
}

bool install_interposition_hooks_for_process() {
    if (!g_active_manager) {
        log_msg(LOG_ERROR, "virt: install_interposition_hooks_for_process with no active manager");
        return false;
    }
    // The saved originals are process-global, and an earlier
    // load_library install in the same process (the host test) may
    // have filled them with HOST-libc functions. This install runs
    // in the guest child, where the originals must be the GUEST
    // libc's (different TLS layout — a host original would read the
    // host's errno slot). Reset them so this scan's resolutions win.
    // The parent is unaffected (fork copied the memory).
    g_real_open = nullptr;
    g_real_open64 = nullptr;
    g_real_openat = nullptr;
    g_real_openat64 = nullptr;
    g_real_ioctl = nullptr;
    g_real_mmap = nullptr;
    g_real_mmap64 = nullptr;
    g_real_close = nullptr;
    g_real_syscall = nullptr;
    g_guest_errno_location = nullptr;
    // The host executable and this library must keep their own GOTs:
    // their code is what the hooks are written in, and patching it
    // would route our own internals through the hooks.
    char self_exe[4096] = "";
    ssize_t n = ::readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    std::string self_exe_s = n > 0 ? std::string(self_exe, (size_t)n) : "";
    // Bases of the loader-registered guest images (exec + interp):
    // they are in the parent's maps too (mapped by load_program
    // before the fork), so they are exempt from the parent-mapping
    // exclusion below. Bases are inherited unchanged across the
    // fork, so they identify the images regardless of path form.
    std::set<uintptr_t> registry_bases;
    for (const LoadedImage* img : registered_images()) registry_bases.insert(img->base);

    std::string maps;
    if (!read_self_maps(&maps)) {
        log_msg(LOG_ERROR, "virt: cannot read /proc/self/maps");
        return false;
    }
    const bool trace = ::getenv("GUEST_VIRT_TRACE") != nullptr;
    if (trace) std::fprintf(stderr, "[virt-trace] read %zu bytes of maps\n", maps.size());
    // Group mappings by pathname; keep the lowest-start offset-0 mapping.
    std::map<std::string, uintptr_t> base_by_path;
    size_t pos = 0;
    while (pos < maps.size()) {
        size_t eol = maps.find('\n', pos);
        if (eol == std::string::npos) eol = maps.size();
        std::string line = maps.substr(pos, eol - pos);
        pos = eol + 1;
        uintptr_t start = 0, end = 0, offset = 0;
        char perms[8] = "";
        char dev[16] = "";
        unsigned long inode = 0;
        int path_off = 0;
        if (std::sscanf(line.c_str(), "%lx-%lx %7s %lx %15s %lu %n", &start, &end, perms,
                         &offset, dev, &inode, &path_off) < 6) {
            continue;
        }
        if (path_off <= 0 || (size_t)path_off >= line.size()) continue;
        std::string path = line.substr((size_t)path_off);
        size_t first = path.find_first_not_of(" \t");
        if (first == std::string::npos) continue;
        path = path.substr(first);
        if (path.empty() || path[0] == '[') continue;  // [heap], [stack], ...
        if (offset != 0) continue;
        // Skip a mapping that already existed in the parent (a host
        // library, e.g. the host's libc.so.6) unless it is one of the
        // loader-registered guest images (exec/interp, mapped by
        // load_program before the fork). Without this, the same file
        // mapped twice (host + guest libc) collapses to the host's
        // copy and hook originals resolve to host-libc functions,
        // whose TLS layout differs from the guest's.
        if (mapping_present_before_fork(path, start) &&
            registry_bases.find(start) == registry_bases.end()) {
            continue;
        }
        auto it = base_by_path.find(path);
        if (it == base_by_path.end() || start < it->second) base_by_path[path] = start;
    }
    std::vector<LoadedImage> images;
    for (const auto& kv : base_by_path) {
        if (kv.first == self_exe_s) continue;
        if (kv.first.find("libguestengine") != std::string::npos) continue;
        if (trace) {
            std::fprintf(stderr, "[virt-trace] image_from_memory %s base=0x%lx\n",
                         kv.first.c_str(), (unsigned long)kv.second);
        }
        LoadedImage img;
        if (image_from_memory(kv.first, kv.second, &img)) images.push_back(std::move(img));
        if (trace) std::fprintf(stderr, "[virt-trace]   -> ok=%d\n", (int)img.ok);
    }
    if (trace) {
        std::fprintf(stderr, "[virt-trace] process scan: %zu images\n", images.size());
        for (const LoadedImage& img : images) {
            std::fprintf(stderr,
                         "[virt-trace]   image %s base=0x%lx bias=0x%lx dynsym=0x%lx "
                         "dynstr=0x%lx rela=0x%lx+%zu jmprel=0x%lx+%zu syms=%zu\n",
                         img.path.c_str(), (unsigned long)img.base,
                         (unsigned long)img.load_bias, (unsigned long)img.dynsym,
                         (unsigned long)img.dynstr, (unsigned long)img.rela, img.rela_size,
                         (unsigned long)img.jmprel, img.jmprel_size, img.sym_count);
        }
    }
    int patched = 0;
    for (const LoadedImage& img : images) {
        if (trace) std::fprintf(stderr, "[virt-trace] patching %s\n", img.path.c_str());
        patch_image_got(img, images, &patched);
        if (trace) {
            std::fprintf(stderr, "[virt-trace] patched %s (total %d)\n", img.path.c_str(),
                         patched);
        }
    }
    // Resolve the guest libc's __errno_location so hooks can set the
    // guest's errno (see set_guest_errno). Done after the scan, when
    // the guest libc is among the images.
    if (!g_guest_errno_location) {
        uintptr_t addr = resolve_symbol_everywhere("__errno_location", images);
        if (addr) {
            g_guest_errno_location = reinterpret_cast<ErrnoLocationFn>(addr);
            if (trace) {
                std::fprintf(stderr, "[virt-trace] guest __errno_location=0x%lx\n",
                             (unsigned long)addr);
            }
        }
    }
    log_msg(LOG_INFO, "virt: hooked %d GOT slots in %zu mapped images", patched, images.size());
    return true;
}

}  // namespace openphone::guest
