// OpenPhone Phase 2 (M2.4) — virtual filesystem layer.
//
// Port/adaptation of the node table and content generators from the
// user-supplied vphone-oss clean-room skeleton (src/userkernel/vfs.c),
// rewritten in C++17 with our own structure: std::string rendering
// instead of the C sbuf, a per-instance mutex instead of process
// globals, and no uk_* symbols. See vfs.h for the wiring contract.
//
// Deliberate differences from the skeleton:
//   - No dynamic node registry (uk_vfs_register/unregister): nothing
//     in our codebase registers nodes at runtime, so the static
//     39-node table is the whole registry.
//   - No uk_vfs_stat()/fd_path()/fd_node()/dump(): not needed by the
//     parent; snapshot()/readlink()/is_device_fd() cover the uses.
//   - No per-guest ASLR slide: the skeleton's guest struct carried a
//     base_offset_delta added to the 0x7000000000 region base; our
//     GuestIdentity has no such field, so regions start at the fixed
//     base. (The map is synthetic either way; nothing in the guest
//     can distinguish a fixed base from a slid one.)
//   - open() on a path outside the table returns -ENOENT (the
//     skeleton returned a PASSTHROUGH sentinel for non-owned paths).
//     The parent must check is_virtual_path() first and only call
//     open() for virtual paths, so -ENOENT here is unambiguous.
//   - write() to a writable node still appends the bytes to the open
//     file's buffer (skeleton behaviour) AND updates the stored
//     state via the put callback; a fresh open renders the new value.

#include "vfs.h"

#include <cerrno>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>

#include "elf_loader.h"

namespace openphone::guest {

namespace {

// Synthetic kernel release the guest sees in /proc/version and
// /proc/sys/kernel/osrelease (Android 12 look, same as the skeleton).
constexpr const char* kKernelRelease = "5.10.0-android12-9";
constexpr int kGuestInitPid = 1;

void addf(std::string& s, const char* fmt, ...) {
    char stack_buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n < (int)sizeof(stack_buf)) {
        s.append(stack_buf, (size_t)n);
        return;
    }
    std::vector<char> heap_buf((size_t)n + 1);
    va_start(ap, fmt);
    vsnprintf(heap_buf.data(), heap_buf.size(), fmt, ap);
    va_end(ap);
    s.append(heap_buf.data(), (size_t)n);
}

// Keep only filename-safe characters; stop at '/'. Falls back when
// the result would be empty.
std::string sanitise(const std::string& src, const char* fallback) {
    std::string out;
    const std::string& in = src.empty() ? fallback : src;
    for (char c : in) {
        if (c == '/') break;
        unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) || c == '.' || c == '_' || c == '-' || c == ':' ||
            c == '@' || c == '+' || c == ' ')
            out.push_back(c);
    }
    if (out.empty()) out = fallback;
    return out;
}

// Resolve /proc/<token>/... to the guest pid; anything else is
// invisible (-ENOENT). "self" and "thread-self" map to the guest pid.
int path_pid(const VirtualFs& fs, const std::string& path, int* pid_out) {
    if (path.compare(0, 6, "/proc/") != 0) return -ENOENT;
    size_t slash = path.find('/', 6);
    std::string tok = (slash == std::string::npos)
                          ? path.substr(6)
                          : path.substr(6, slash - 6);
    if (tok.empty()) return -ENOENT;
    if (tok == "self" || tok == "thread-self") {
        *pid_out = fs.guest_pid();
        return 0;
    }
    char* end = nullptr;
    long v = std::strtol(tok.c_str(), &end, 10);
    if (!end || *end != '\0' || v <= 0) return -ENOENT;
    if ((int)v != fs.guest_pid()) return -ENOENT;  // other pids stay invisible
    *pid_out = (int)v;
    return 0;
}

// ---- memory map model --------------------------------------------------
// Synthetic, fixed layout starting at 0x7000000000: the guest's
// app_process64, runtime, bionic libc, libbinder, libc++ and anon
// regions. No host address ever appears here.

struct RegionDesc {
    unsigned long gap;
    unsigned long size;
    const char* perm;
    unsigned long off;
    const char* dev;
    unsigned long ino;
    const char* name;
};

constexpr RegionDesc kRegions[] = {
    {0x0, 0x1000, "r--p", 0x0, "fd:01", 1001, "/system/bin/app_process64"},
    {0x0, 0x1a000, "r-xp", 0x1000, "fd:01", 1001, "/system/bin/app_process64"},
    {0x0, 0x1000, "r--p", 0x1b000, "fd:01", 1001, "/system/bin/app_process64"},
    {0x0, 0x2000, "rw-p", 0x1c000, "fd:01", 1001, "/system/bin/app_process64"},
    {0xf0000, 0x1000, "r--p", 0x0, "fd:01", 2045, "/system/lib64/libandroid_runtime.so"},
    {0x0, 0x120000, "r-xp", 0x1000, "fd:01", 2045, "/system/lib64/libandroid_runtime.so"},
    {0x0, 0x1000, "r--p", 0x121000, "fd:01", 2045, "/system/lib64/libandroid_runtime.so"},
    {0x0, 0x2000, "rw-p", 0x122000, "fd:01", 2045, "/system/lib64/libandroid_runtime.so"},
    {0x100000, 0x1000, "r--p", 0x0, "fd:01", 3100, "/apex/com.android.runtime/lib64/bionic/libc.so"},
    {0x0, 0x2a000, "r-xp", 0x1000, "fd:01", 3100, "/apex/com.android.runtime/lib64/bionic/libc.so"},
    {0x0, 0x1000, "r--p", 0x2b000, "fd:01", 3100, "/apex/com.android.runtime/lib64/bionic/libc.so"},
    {0x0, 0x3000, "rw-p", 0x2c000, "fd:01", 3100, "/apex/com.android.runtime/lib64/bionic/libc.so"},
    {0x80000, 0x1000, "r--p", 0x0, "fd:01", 3222, "/system/lib64/libbinder.so"},
    {0x0, 0x80000, "r-xp", 0x1000, "fd:01", 3222, "/system/lib64/libbinder.so"},
    {0x0, 0x1000, "r--p", 0x81000, "fd:01", 3222, "/system/lib64/libbinder.so"},
    {0x0, 0x2000, "rw-p", 0x82000, "fd:01", 3222, "/system/lib64/libbinder.so"},
    {0x40000, 0x1000, "r--p", 0x0, "fd:01", 4111, "/system/lib64/libc++_shared.so"},
    {0x0, 0x40000, "r-xp", 0x1000, "fd:01", 4111, "/system/lib64/libc++_shared.so"},
    {0x0, 0x1000, "r--p", 0x41000, "fd:01", 4111, "/system/lib64/libc++_shared.so"},
    {0x0, 0x2000, "rw-p", 0x42000, "fd:01", 4111, "/system/lib64/libc++_shared.so"},
    {0x200000, 0x80000, "rw-p", 0x0, "00:00", 0, "[anon:libc_malloc]"},
    {0x0, 0x200000, "rw-p", 0x0, "00:00", 0, "[anon:art-main]"},
    {0x100000, 0x40000, "rw-p", 0x0, "00:00", 0, "[heap]"},
    {0x100000, 0x80000, "rw-p", 0x0, "00:00", 0, "[stack]"},
    {0x1000000, 0x1000, "r-xp", 0x0, "00:00", 0, "[vdso]"},
    {0x1000, 0x2000, "r--p", 0x0, "00:00", 0, "[vvar]"},
};
constexpr size_t kRegionCount = sizeof(kRegions) / sizeof(kRegions[0]);

struct Region {
    unsigned long start = 0, end = 0;
    const char* perm = "";
    unsigned long off = 0;
    const char* dev = "";
    unsigned long ino = 0;
    const char* name = "";
    unsigned long size_kb = 0, rss_kb = 0, pss_kb = 0;
};

std::array<Region, kRegionCount> build_regions() {
    std::array<Region, kRegionCount> r;
    unsigned long cur = 0x7000000000UL;
    for (size_t i = 0; i < kRegionCount; i++) {
        const RegionDesc& d = kRegions[i];
        cur += d.gap;
        r[i].start = cur;
        r[i].end = cur + d.size;
        r[i].perm = d.perm;
        r[i].off = d.off;
        r[i].dev = d.dev;
        r[i].ino = d.ino;
        r[i].name = d.name;
        r[i].size_kb = d.size / 1024;
        r[i].rss_kb = (d.size / 1024) / 2 + 4;
        r[i].pss_kb = (d.size / 1024) / 3 + 4;
        cur += d.size;
    }
    return r;
}

// ---- generators --------------------------------------------------------
// Signature: return the full content length, or a negative errno.
// `out` is appended to (callers pass an empty string).

using GenFn = int (*)(const VirtualFs& fs, const std::string& path, std::string& out);
using PutFn = int (*)(VirtualFs& fs, const std::string& path, const void* buf, size_t n);

int gen_maps(const VirtualFs& fs, const std::string& path, std::string& out) {
    int pid = 0;
    int rc = path_pid(fs, path, &pid);
    if (rc) return rc;
    auto r = build_regions();
    for (const auto& reg : r) {
        addf(out, "%08lx-%08lx %s %08lx %s %8lu", reg.start, reg.end, reg.perm,
             reg.off, reg.dev, reg.ino);
        if (reg.name && reg.name[0]) addf(out, " %s", reg.name);
        out += "\n";
    }
    return (int)out.size();
}

int gen_smaps(const VirtualFs& fs, const std::string& path, std::string& out) {
    int pid = 0;
    int rc = path_pid(fs, path, &pid);
    if (rc) return rc;
    auto r = build_regions();
    for (const auto& reg : r) {
        addf(out, "%08lx-%08lx %s %08lx %s %8lu", reg.start, reg.end, reg.perm,
             reg.off, reg.dev, reg.ino);
        if (reg.name && reg.name[0]) addf(out, " %s", reg.name);
        out += "\n";
        addf(out, "Size:              %8lu kB\n", reg.size_kb);
        out += "KernelPageSize:        4 kB\n";
        out += "MMUPageSize:           4 kB\n";
        addf(out, "Rss:               %8lu kB\n", reg.rss_kb);
        addf(out, "Pss:               %8lu kB\n", reg.pss_kb);
        addf(out, "Shared_Clean:      %8lu kB\n", reg.rss_kb / 4);
        out += "Shared_Dirty:            0 kB\n";
        addf(out, "Private_Clean:     %8lu kB\n", reg.rss_kb / 4);
        addf(out, "Private_Dirty:     %8lu kB\n", reg.pss_kb / 2);
        addf(out, "Referenced:        %8lu kB\n", reg.rss_kb);
        out += "Anonymous:               0 kB\n";
        out += "LazyFree:                0 kB\n";
        out += "AnonHugePages:           0 kB\n";
        out += "ShmemPmdMapped:          0 kB\n";
        out += "FilePmdMapped:           0 kB\n";
        out += "Shared_Hugetlb:          0 kB\n";
        out += "Private_Hugetlb:         0 kB\n";
        out += "Swap:                    0 kB\n";
        out += "SwapPss:                 0 kB\n";
        out += "Locked:                  0 kB\n";
        out += "THPeligible:    0\n";
        addf(out, "VmFlags: %s\n",
             std::strchr(reg.perm, 'x') ? "rd ex mr mw me dw sd" : "rd wr mr mw me ac");
    }
    return (int)out.size();
}

int gen_status(const VirtualFs& fs, const std::string& path, std::string& out) {
    int pid = 0;
    int rc = path_pid(fs, path, &pid);
    if (rc) return rc;
    auto r = build_regions();
    unsigned long vmsize = 0, vmrss = 0, vmexe = 0, vmlib = 0, vmstk = 0;
    for (const auto& reg : r) {
        vmsize += reg.size_kb;
        vmrss += reg.rss_kb;
        if (std::strchr(reg.perm, 'x')) vmexe += reg.size_kb;
        if (reg.name && reg.name[0] == '/') vmlib += reg.size_kb;
        if (std::strcmp(reg.name, "[stack]") == 0) vmstk += reg.size_kb;
    }
    unsigned uid = (unsigned)fs.guest_uid();
    unsigned gid = (unsigned)fs.guest_gid();
    addf(out, "Name:\t%s\n", fs.guest_name().c_str());
    out += "Umask:\t0022\n";
    out += "State:\tS (sleeping)\n";
    addf(out, "Tgid:\t%d\n", pid);
    out += "Ngid:\t0\n";
    addf(out, "Pid:\t%d\n", pid);
    addf(out, "PPid:\t%d\n", kGuestInitPid);
    out += "TracerPid:\t0\n";
    addf(out, "Uid:\t%u\t%u\t%u\t%u\n", uid, uid, uid, uid);
    addf(out, "Gid:\t%u\t%u\t%u\t%u\n", gid, gid, gid, gid);
    out += "FDSize:\t256\n";
    addf(out, "Groups:\t%u\n", gid);
    addf(out, "NStgid:\t%d\n", pid);
    addf(out, "NSpid:\t%d\n", pid);
    addf(out, "NSpgid:\t%d\n", pid);
    addf(out, "NSsid:\t%d\n", pid);
    addf(out, "VmPeak:\t%8lu kB\n", vmsize + 64);
    addf(out, "VmSize:\t%8lu kB\n", vmsize);
    out += "VmLck:\t       0 kB\n";
    out += "VmPin:\t       0 kB\n";
    addf(out, "VmHWM:\t%8lu kB\n", vmrss + 32);
    addf(out, "VmRSS:\t%8lu kB\n", vmrss);
    addf(out, "RssAnon:\t%8lu kB\n", vmrss / 2);
    addf(out, "RssFile:\t%8lu kB\n", vmrss / 3);
    addf(out, "RssShmem:\t%8lu kB\n", vmrss / 8);
    addf(out, "VmData:\t%8lu kB\n", vmsize / 3);
    addf(out, "VmStk:\t%8lu kB\n", vmstk ? vmstk : 132);
    addf(out, "VmExe:\t%8lu kB\n", vmexe ? vmexe : 108);
    addf(out, "VmLib:\t%8lu kB\n", vmlib);
    addf(out, "VmPTE:\t%8lu kB\n", vmsize / 64 + 4);
    out += "VmSwap:\t       0 kB\n";
    out += "HugetlbPages:\t       0 kB\n";
    out += "CoreDumping:\t0\n";
    out += "THP_enabled:\t0\n";
    out += "SigQ:\t0/32768\n";
    out += "SigPnd:\t0000000000000000\n";
    out += "ShdPnd:\t0000000000000000\n";
    out += "SigBlk:\t0000000000001200\n";
    out += "SigIgn:\t0000000000000001\n";
    out += "SigCgt:\t00000006400084f8\n";
    out += "CapInh:\t0000000000000000\n";
    out += "CapPrm:\t0000000000000000\n";
    out += "CapEff:\t0000000000000000\n";
    out += "CapBnd:\t0000000000000000\n";
    out += "CapAmb:\t0000000000000000\n";
    out += "NoNewPrivs:\t0\n";
    out += "Seccomp:\t0\n";
    out += "Seccomp_filters:\t0\n";
    out += "Speculation_Store_Bypass:\tthread vulnerable\n";
    out += "Cpus_allowed:\tff\n";
    out += "Cpus_allowed_list:\t0-7\n";
    out += "Mems_allowed:\t1\n";
    out += "Mems_allowed_list:\t0\n";
    out += "voluntary_ctxt_switches:\t4213\n";
    out += "nonvoluntary_ctxt_switches:\t87\n";
    return (int)out.size();
}

int gen_stat(const VirtualFs& fs, const std::string& path, std::string& out) {
    int pid = 0;
    int rc = path_pid(fs, path, &pid);
    if (rc) return rc;
    auto r = build_regions();
    unsigned long vsize = 0, rss_kb = 0;
    for (const auto& reg : r) {
        vsize += (reg.end - reg.start);
        rss_kb += reg.rss_kb;
    }
    addf(out, "%d (%s) S %d %d %d 0 -1 4194304", pid, fs.guest_name().c_str(),
         kGuestInitPid, pid, pid);
    out += " 21364 0 61 0 1483 392 0 0 20 0 8 0 2468100";
    addf(out, " %lu %lu", vsize, rss_kb * 4);
    out += " 18446744073709551615";
    addf(out, " %lu %lu %lu", r[0].start, r[3].end, r[kRegionCount - 3].start);
    out += " 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0";
    out += "\n";
    return (int)out.size();
}

int gen_cmdline(const VirtualFs& fs, const std::string& path, std::string& out) {
    int pid = 0;
    int rc = path_pid(fs, path, &pid);
    if (rc) return rc;
    out += "/system/bin/app_process64";
    out.push_back('\0');
    out += fs.guest_name();
    out.push_back('\0');
    return (int)out.size();
}

int gen_comm(const VirtualFs& fs, const std::string& /*path*/, std::string& out) {
    addf(out, "%s\n", fs.guest_name().c_str());
    return (int)out.size();
}

int put_comm(VirtualFs& fs, const std::string& /*path*/, const void* buf, size_t n) {
    return fs.set_comm(buf, n);
}

int gen_oom_score_adj(const VirtualFs& fs, const std::string& /*path*/, std::string& out) {
    addf(out, "%d\n", fs.oom_score_adj());
    return (int)out.size();
}

int gen_oom_adj(const VirtualFs& fs, const std::string& /*path*/, std::string& out) {
    addf(out, "%d\n", fs.oom_adj());
    return (int)out.size();
}

int put_oom_score_adj(VirtualFs& fs, const std::string& /*path*/, const void* buf, size_t n) {
    return fs.set_oom_score_adj(buf, n);
}

int put_oom_adj(VirtualFs& fs, const std::string& /*path*/, const void* buf, size_t n) {
    return fs.set_oom_adj(buf, n);
}

int gen_cwd_link(const VirtualFs& fs, const std::string& /*path*/, std::string& out) {
    addf(out, "/data/data/%s", fs.guest_package().c_str());
    return (int)out.size();
}

int gen_attr_current(const VirtualFs& fs, const std::string& /*path*/, std::string& out) {
    out += (fs.guest_uid() == 0) ? "u:r:su:s0\n" : "u:r:untrusted_app:s0\n";
    return (int)out.size();
}

int gen_mounts(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "rootfs / rootfs ro,seclabel,relatime 0 0\n";
    out += "tmpfs /dev tmpfs rw,nosuid,mode=755 0 0\n";
    out += "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620 0 0\n";
    out += "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n";
    out += "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n";
    out += "/dev/block/dm-0 /system ext4 ro,seclabel,relatime 0 0\n";
    out += "/dev/block/dm-1 /vendor ext4 ro,seclabel,relatime 0 0\n";
    out += "/dev/block/dm-2 /product ext4 ro,seclabel,relatime 0 0\n";
    out += "tmpfs /apex tmpfs rw,nosuid,nodev,mode=755 0 0\n";
    out += "/dev/block/userdata /data f2fs rw,seclabel,nosuid,nodev,noatime 0 0\n";
    out += "tmpfs /mnt/runtime tmpfs rw,nosuid,nodev,mode=755 0 0\n";
    out += "binder /dev/binder binder rw,nosuid,nodev,noexec,relatime 0 0\n";
    out += "hwbinder /dev/hwbinder hwbinder rw,nosuid,nodev,noexec,relatime 0 0\n";
    out += "vndbinder /dev/vndbinder vndbinder rw,nosuid,nodev,noexec,relatime 0 0\n";
    return (int)out.size();
}

int gen_mountinfo(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "1 1 0:1 / / rw,seclabel,relatime - rootfs rootfs rw\n";
    out += "2 1 0:2 / /dev rw,nosuid,mode=755 - tmpfs tmpfs rw,mode=755\n";
    out += "3 1 0:3 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw\n";
    out += "4 1 0:4 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n";
    out += "5 1 0:5 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n";
    out += "6 1 254:0 / /system ro,seclabel,relatime - ext4 /dev/block/dm-0 ro\n";
    out += "7 1 254:1 / /vendor ro,seclabel,relatime - ext4 /dev/block/dm-1 ro\n";
    out += "8 1 254:2 / /product ro,seclabel,relatime - ext4 /dev/block/dm-2 ro\n";
    out += "9 1 0:6 / /apex rw,nosuid,nodev,mode=755 - tmpfs tmpfs rw,mode=755\n";
    out += "10 1 254:3 / /data rw,seclabel,nosuid,nodev,noatime - f2fs /dev/block/userdata rw\n";
    out += "11 1 0:7 / /mnt/runtime rw,nosuid,nodev,mode=755 - tmpfs tmpfs rw,mode=755\n";
    out += "12 1 0:8 / /dev/binder rw,nosuid,nodev,noexec,relatime - binder binder rw\n";
    out += "13 1 0:9 / /dev/hwbinder rw,nosuid,nodev,noexec,relatime - hwbinder hwbinder rw\n";
    out += "14 1 0:10 / /dev/vndbinder rw,nosuid,nodev,noexec,relatime - vndbinder vndbinder rw\n";
    return (int)out.size();
}

// ---- system-wide /proc -----------------------------------------------

int gen_meminfo(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    addf(out, "MemTotal:       %8lu kB\n", 7864320UL);
    addf(out, "MemFree:        %8lu kB\n", 1048576UL);
    addf(out, "MemAvailable:   %8lu kB\n", 3145728UL);
    addf(out, "Buffers:        %8lu kB\n", 65536UL);
    addf(out, "Cached:         %8lu kB\n", 1572864UL);
    addf(out, "SwapCached:     %8lu kB\n", 0UL);
    addf(out, "Active:         %8lu kB\n", 2097152UL);
    addf(out, "Inactive:       %8lu kB\n", 1048576UL);
    addf(out, "Active(anon):   %8lu kB\n", 1572864UL);
    addf(out, "Inactive(anon): %8lu kB\n", 262144UL);
    addf(out, "Active(file):   %8lu kB\n", 524288UL);
    addf(out, "Inactive(file): %8lu kB\n", 786432UL);
    addf(out, "Unevictable:    %8lu kB\n", 0UL);
    addf(out, "Mlocked:        %8lu kB\n", 0UL);
    addf(out, "SwapTotal:      %8lu kB\n", 0UL);
    addf(out, "SwapFree:       %8lu kB\n", 0UL);
    addf(out, "Dirty:          %8lu kB\n", 512UL);
    addf(out, "Writeback:      %8lu kB\n", 0UL);
    addf(out, "AnonPages:      %8lu kB\n", 1572864UL);
    addf(out, "Mapped:         %8lu kB\n", 524288UL);
    addf(out, "Shmem:          %8lu kB\n", 8192UL);
    addf(out, "KReclaimable:   %8lu kB\n", 32768UL);
    addf(out, "Slab:           %8lu kB\n", 131072UL);
    addf(out, "SReclaimable:   %8lu kB\n", 65536UL);
    addf(out, "SUnreclaim:     %8lu kB\n", 65536UL);
    addf(out, "KernelStack:    %8lu kB\n", 32768UL);
    addf(out, "PageTables:     %8lu kB\n", 16384UL);
    addf(out, "NFS_Unstable:   %8lu kB\n", 0UL);
    addf(out, "Bounce:         %8lu kB\n", 0UL);
    addf(out, "CommitLimit:    %8lu kB\n", 3932160UL);
    addf(out, "Committed_AS:   %8lu kB\n", 4194304UL);
    addf(out, "VmallocTotal:   %8lu kB\n", 263061440UL);
    addf(out, "VmallocUsed:    %8lu kB\n", 0UL);
    addf(out, "VmallocChunk:   %8lu kB\n", 0UL);
    addf(out, "Percpu:         %8lu kB\n", 8192UL);
    addf(out, "HardwareCorrupted: %5lu kB\n", 0UL);
    addf(out, "AnonHugePages:  %8lu kB\n", 131072UL);
    addf(out, "ShmemHugePages: %8lu kB\n", 0UL);
    addf(out, "ShmemPmdMapped: %8lu kB\n", 0UL);
    addf(out, "FileHugePages:  %8lu kB\n", 0UL);
    addf(out, "FilePmdMapped:  %8lu kB\n", 0UL);
    addf(out, "CmaTotal:       %8lu kB\n", 0UL);
    addf(out, "CmaFree:        %8lu kB\n", 0UL);
    addf(out, "HugePages_Total: %7lu\n", 0UL);
    addf(out, "HugePages_Free:  %7lu\n", 0UL);
    addf(out, "HugePages_Rsvd:  %7lu\n", 0UL);
    addf(out, "HugePages_Surp:  %7lu\n", 0UL);
    addf(out, "Hugepagesize:   %8lu kB\n", 2048UL);
    addf(out, "Hugetlb:        %8lu kB\n", 0UL);
    return (int)out.size();
}

int gen_cpuinfo(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    for (int i = 0; i < 8; i++) {
        addf(out, "processor\t: %d\n", i);
        out += "BogoMIPS\t: 38.40\n";
        out += "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics\n";
        out += "CPU implementer\t: 0x41\n";
        out += "CPU architecture: 8\n";
        out += "CPU variant\t: 0x0\n";
        out += "CPU part\t: 0xd05\n";
        addf(out, "CPU revision\t: %d\n\n", i % 2);
    }
    out += "Hardware\t: Qualcomm Technologies, Inc SM8350\n";
    out += "Revision\t: 0000\n";
    out += "Serial\t\t: 0000000000000000\n";
    return (int)out.size();
}

int gen_proc_stat(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "cpu  21364 1218 8913 1782940 409 1211 396 0 0 0\n";
    for (int i = 0; i < 8; i++)
        addf(out, "cpu%d 2670 152 1114 222867 51 151 49 0 0 0\n", i);
    out += "intr 1204567 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
    out += "ctxt 1854291\n";
    out += "btime 1700000000\n";
    out += "processes 9312\n";
    out += "procs_running 2\n";
    out += "procs_blocked 0\n";
    out += "softirq 412875 12189 259201 1204 12982 0 0 0 0 0 0 0\n";
    return (int)out.size();
}

int gen_uptime(const VirtualFs& fs, const std::string& /*path*/, std::string& out) {
    double up = fs.guest_uptime();
    addf(out, "%.2f %.2f\n", up, up * 0.87);
    return (int)out.size();
}

int gen_version(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    addf(out,
         "Linux version %s (build@android-12) "
         "(clang version 12.0.5) #1 SMP PREEMPT Thu Jan 1 00:00:00 UTC 2022\n",
         kKernelRelease);
    return (int)out.size();
}

int gen_loadavg(const VirtualFs& fs, const std::string& /*path*/, std::string& out) {
    addf(out, "0.24 0.31 0.28 1/256 %d\n", fs.guest_pid());
    return (int)out.size();
}

int gen_osrelease(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    addf(out, "%s\n", kKernelRelease);
    return (int)out.size();
}

// ---- /proc/net: header only, so host sockets never leak --------------

int gen_net_socket_header(const VirtualFs& /*fs*/, const std::string& /*path*/,
                          std::string& out) {
    out += "  sl  local_address rem_address   st tx_queue rx_queue "
           "tr tm->when retrnsmt   uid  timeout inode\n";
    return (int)out.size();
}

int gen_net_arp(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "IP address       HW type     Flags       HW address"
           "            Mask     Device\n";
    return (int)out.size();
}

int gen_net_route(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\t"
           "Mask\t\tMTU\tWindow\tIRTT\n";
    return (int)out.size();
}

// ---- directory listings and /sys --------------------------------------

int gen_dir_proc(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "self\nthread-self\nnet\nsys\nmeminfo\ncpuinfo\nstat\n"
           "uptime\nversion\nloadavg\n";
    return (int)out.size();
}

int gen_dir_proc_self(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "attr\ncmdline\ncomm\ncwd\nexe\nmaps\nmountinfo\nmounts\n"
           "oom_adj\noom_score_adj\nsmaps\nstat\nstatus\n";
    return (int)out.size();
}

int gen_dir_proc_net(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "arp\nroute\ntcp\ntcp6\nudp\nudp6\n";
    return (int)out.size();
}

int gen_dir_sys_virtual(const VirtualFs& /*fs*/, const std::string& /*path*/,
                        std::string& out) {
    out += "misc\n";
    return (int)out.size();
}

int gen_dir_sys_misc(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "binder\nhwbinder\nvndbinder\n";
    return (int)out.size();
}

int gen_dir_sys_class(const VirtualFs& /*fs*/, const std::string& /*path*/, std::string& out) {
    out += "android_usb\nbinder\ngraphics\nhwbinder\ninput\nmem\nmisc\n"
           "net\nvndbinder\n";
    return (int)out.size();
}

int gen_uevent(const VirtualFs& /*fs*/, const std::string& path, std::string& out) {
    const char* dev = "binder";
    unsigned major = 10, minor = 59;
    if (path.find("hwbinder") != std::string::npos) {
        dev = "hwbinder";
        minor = 60;
    } else if (path.find("vndbinder") != std::string::npos) {
        dev = "vndbinder";
        minor = 61;
    }
    addf(out, "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\n", major, minor, dev);
    return (int)out.size();
}

}  // namespace

namespace {

// Prefixes this layer owns: unknown children give -ENOENT rather than
// being forwarded to the host.
constexpr const char* kOwnedPrefixes[] = {
    "/proc",
    "/sys/devices/virtual",
    "/sys/class",
    "/dev/binder",
    "/dev/hwbinder",
    "/dev/vndbinder",
};

bool seg_match(const char* pat, const char* str) {
    while (*pat && *str) {
        if (*pat == '/' && *str == '/') {
            pat++;
            str++;
            continue;
        }
        if (*pat != *str) {
            // "*" matches exactly one segment.
            if (*pat == '*' && (pat[1] == '/' || pat[1] == '\0') && *str != '/') {
                const char* s = str;
                while (*s && *s != '/') s++;
                if (*s == '\0' && pat[1] == '\0') return true;
                if (*s == '/' && pat[1] == '/') {
                    pat += 2;
                    str = s + 1;
                    continue;
                }
            }
            return false;
        }
        pat++;
        str++;
    }
    while (*pat == '/') pat++;
    while (*str == '/') str++;
    return *pat == '\0' && *str == '\0';
}

}  // namespace

// ---- node table --------------------------------------------------------
// Same paths and kinds as the skeleton. "*" matches exactly one path
// segment (self, thread-self, or the guest pid) in the /proc/* rows.
// Lives in this member function so it can use the private Node type.

VirtualFs::VirtualFs() {
    files_.resize(kMaxVFiles);
}

const VirtualFs::Node* VirtualFs::node_table(int* count) {
    static const Node kNodes[] = {
        // /proc directories
        {"/proc", NodeKind::kDirectory, false, nullptr, gen_dir_proc, nullptr},
        {"/proc/self", NodeKind::kDirectory, false, nullptr, gen_dir_proc_self, nullptr},
        {"/proc/net", NodeKind::kDirectory, false, nullptr, gen_dir_proc_net, nullptr},

        // Per-process views; "*" matches self, thread-self or the guest pid.
        {"/proc/*/maps", NodeKind::kGenerated, false, nullptr, gen_maps, nullptr},
        {"/proc/*/smaps", NodeKind::kGenerated, false, nullptr, gen_smaps, nullptr},
        {"/proc/*/status", NodeKind::kGenerated, false, nullptr, gen_status, nullptr},
        {"/proc/*/stat", NodeKind::kGenerated, false, nullptr, gen_stat, nullptr},
        {"/proc/*/cmdline", NodeKind::kGenerated, false, nullptr, gen_cmdline, nullptr},

        // /proc/self extras
        {"/proc/self/comm", NodeKind::kGenerated, true, nullptr, gen_comm, put_comm},
        {"/proc/self/cwd", NodeKind::kSymlink, false, nullptr, gen_cwd_link, nullptr},
        {"/proc/self/exe", NodeKind::kSymlink, false, "/system/bin/app_process", nullptr, nullptr},
        {"/proc/self/mountinfo", NodeKind::kGenerated, false, nullptr, gen_mountinfo, nullptr},
        {"/proc/self/mounts", NodeKind::kGenerated, false, nullptr, gen_mounts, nullptr},
        {"/proc/self/attr/current", NodeKind::kGenerated, false, nullptr, gen_attr_current,
         nullptr},
        {"/proc/self/oom_score_adj", NodeKind::kGenerated, true, nullptr, gen_oom_score_adj,
         put_oom_score_adj},
        {"/proc/self/oom_adj", NodeKind::kGenerated, true, nullptr, gen_oom_adj, put_oom_adj},

        // System-wide /proc
        {"/proc/meminfo", NodeKind::kGenerated, false, nullptr, gen_meminfo, nullptr},
        {"/proc/cpuinfo", NodeKind::kGenerated, false, nullptr, gen_cpuinfo, nullptr},
        {"/proc/stat", NodeKind::kGenerated, false, nullptr, gen_proc_stat, nullptr},
        {"/proc/uptime", NodeKind::kGenerated, false, nullptr, gen_uptime, nullptr},
        {"/proc/version", NodeKind::kGenerated, false, nullptr, gen_version, nullptr},
        {"/proc/loadavg", NodeKind::kGenerated, false, nullptr, gen_loadavg, nullptr},
        {"/proc/sys/kernel/osrelease", NodeKind::kGenerated, false, nullptr, gen_osrelease,
         nullptr},

        // Network views: header only.
        {"/proc/net/tcp", NodeKind::kGenerated, false, nullptr, gen_net_socket_header, nullptr},
        {"/proc/net/tcp6", NodeKind::kGenerated, false, nullptr, gen_net_socket_header, nullptr},
        {"/proc/net/udp", NodeKind::kGenerated, false, nullptr, gen_net_socket_header, nullptr},
        {"/proc/net/udp6", NodeKind::kGenerated, false, nullptr, gen_net_socket_header, nullptr},
        {"/proc/net/arp", NodeKind::kGenerated, false, nullptr, gen_net_arp, nullptr},
        {"/proc/net/route", NodeKind::kGenerated, false, nullptr, gen_net_route, nullptr},

        // /sys
        {"/sys/devices/virtual", NodeKind::kDirectory, false, nullptr, gen_dir_sys_virtual,
         nullptr},
        {"/sys/devices/virtual/misc", NodeKind::kDirectory, false, nullptr, gen_dir_sys_misc,
         nullptr},
        {"/sys/devices/virtual/misc/binder/uevent", NodeKind::kGenerated, false, nullptr,
         gen_uevent, nullptr},
        {"/sys/devices/virtual/misc/hwbinder/uevent", NodeKind::kGenerated, false, nullptr,
         gen_uevent, nullptr},
        {"/sys/devices/virtual/misc/vndbinder/uevent", NodeKind::kGenerated, false, nullptr,
         gen_uevent, nullptr},
        {"/sys/class", NodeKind::kDirectory, false, nullptr, gen_dir_sys_class, nullptr},
        {"/sys/class/misc", NodeKind::kDirectory, false, nullptr, gen_dir_sys_misc, nullptr},

        // Devices: opened here, ioctls routed by the caller (virt_devices.cpp).
        {"/dev/binder", NodeKind::kDevice, true, nullptr, nullptr, nullptr},
        {"/dev/hwbinder", NodeKind::kDevice, true, nullptr, nullptr, nullptr},
        {"/dev/vndbinder", NodeKind::kDevice, true, nullptr, nullptr, nullptr},
    };
    if (count) *count = (int)(sizeof(kNodes) / sizeof(kNodes[0]));
    return kNodes;
}

void VirtualFs::init(const GuestIdentity& identity) {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    for (auto& f : files_) f = OpenFile();
    identity_ = identity;
    name_ = sanitise(identity.process_name, "app_process");
    package_ = sanitise(identity.package_name, "com.android.app");
    comm_.clear();
    oom_score_adj_ = 0;
    oom_adj_ = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    boot_ns_ = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    ready_ = true;
    log_msg(LOG_INFO, "vfs: %d virtual nodes ready (guest pid %d, name %s)", node_count(),
            identity_.pid, name_.c_str());
}

bool VirtualFs::ready() const {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    return ready_;
}

std::string VirtualFs::guest_name() const {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    if (!comm_.empty()) return comm_;
    return name_.empty() ? "app_process" : name_;
}

std::string VirtualFs::guest_package() const {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    return package_.empty() ? "com.android.app" : package_;
}

double VirtualFs::guest_uptime() const {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    double up = (double)(now_ns - boot_ns_) / 1e9;
    return up + 2500.0;  // the guest has been up for a while
}

int VirtualFs::set_comm(const void* buf, size_t n) {
    if (!buf && n) return -EFAULT;
    const char* c = static_cast<const char*>(buf);
    size_t i = 0;
    while (i < n && i + 1 < 32) {
        if (c[i] == '\n' || c[i] == '\0') break;
        i++;
    }
    if (i == 0) return -EINVAL;
    comm_.assign(c, i);
    return (int)n;
}

int VirtualFs::set_oom_score_adj(const void* buf, size_t n) {
    if (!buf && n) return -EFAULT;
    char tmp[32];
    size_t cp = n < sizeof(tmp) - 1 ? n : sizeof(tmp) - 1;
    std::memcpy(tmp, buf, cp);
    tmp[cp] = '\0';
    char* end = nullptr;
    long v = std::strtol(tmp, &end, 10);
    if (end == tmp) return -EINVAL;
    oom_score_adj_ = (int)v;
    oom_adj_ = (int)v * 17 / 1000;
    return (int)n;
}

int VirtualFs::set_oom_adj(const void* buf, size_t n) {
    if (!buf && n) return -EFAULT;
    char tmp[32];
    size_t cp = n < sizeof(tmp) - 1 ? n : sizeof(tmp) - 1;
    std::memcpy(tmp, buf, cp);
    tmp[cp] = '\0';
    char* end = nullptr;
    long v = std::strtol(tmp, &end, 10);
    if (end == tmp) return -EINVAL;
    oom_adj_ = (int)v;
    oom_score_adj_ = (int)v * 1000 / 17;
    return (int)n;
}

// Lexically normalise an absolute guest path: collapse "//", resolve
// "." and "..", strip trailing slashes and report whether the caller
// asked for a directory. Returns 0, -EINVAL (not absolute / bad
// arguments) or -ENAMETOOLONG.
int VirtualFs::normalise(const char* in, std::string& out, bool* is_dir) {
    if (!in) return -EINVAL;
    if (in[0] != '/') return -EINVAL;
    size_t inlen = std::strlen(in);
    if (inlen >= (size_t)kMaxPath) return -ENAMETOOLONG;
    bool trailing = false;
    bool last_dot = false;
    if (inlen > 1 && in[inlen - 1] == '/') trailing = true;

    std::string work;
    for (const char* p = in; *p;) {
        while (*p == '/') p++;
        if (!*p) break;
        const char* seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if (slen == 1 && seg[0] == '.') {
            last_dot = true;
            continue;
        }
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
            size_t slash = work.rfind('/');
            work.resize(slash == std::string::npos ? 0 : slash);
            last_dot = true;
            continue;
        }
        if (work.size() + 1 + slen >= (size_t)kMaxPath) return -ENAMETOOLONG;
        work.push_back('/');
        work.append(seg, slen);
        last_dot = false;
    }
    if (last_dot) trailing = true;
    if (work.empty()) {
        out = "/";
        if (is_dir) *is_dir = true;
        return 0;
    }
    out = work;
    if (is_dir) *is_dir = trailing;
    return 0;
}

bool VirtualFs::owned_prefix(const std::string& norm) {
    for (const char* prefix : kOwnedPrefixes) {
        size_t n = std::strlen(prefix);
        if (norm.compare(0, n, prefix) == 0 && (norm.size() == n || norm[n] == '/'))
            return true;
    }
    return false;
}

const VirtualFs::Node* VirtualFs::lookup(const std::string& norm) const {
    int count = 0;
    const Node* table = node_table(&count);
    for (int i = 0; i < count; i++) {
        if (std::strchr(table[i].path, '*') == nullptr && norm == table[i].path)
            return &table[i];
    }
    for (int i = 0; i < count; i++) {
        if (std::strchr(table[i].path, '*') && seg_match(table[i].path, norm.c_str()))
            return &table[i];
    }
    return nullptr;
}

int VirtualFs::render(const Node* node, const std::string& path, std::string& out) const {
    out.clear();
    if (node->gen) return node->gen(*this, path, out);
    if (node->content) {
        out = node->content;
        return (int)out.size();
    }
    return 0;
}

bool VirtualFs::is_virtual_path(const char* path) {
    if (!path) return false;
    std::string norm;
    if (normalise(path, norm, nullptr) != 0) return false;
    std::lock_guard<std::recursive_mutex> lock(mu_);
    return lookup(norm) != nullptr || owned_prefix(norm);
}

int VirtualFs::node_count() const {
    int count = 0;
    node_table(&count);
    return count;
}

VirtualFs::OpenFile* VirtualFs::slot(int vfd) {
    if (vfd < kVfdBase || vfd >= kVfdBase + kMaxVFiles) return nullptr;
    OpenFile& f = files_[(size_t)(vfd - kVfdBase)];
    return f.used ? &f : nullptr;
}

const VirtualFs::OpenFile* VirtualFs::slot(int vfd) const {
    if (vfd < kVfdBase || vfd >= kVfdBase + kMaxVFiles) return nullptr;
    const OpenFile& f = files_[(size_t)(vfd - kVfdBase)];
    return f.used ? &f : nullptr;
}

bool VirtualFs::is_virtual_fd(int fd) {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    return slot(fd) != nullptr;
}

bool VirtualFs::is_device_fd(int fd) {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    const OpenFile* f = slot(fd);
    return f != nullptr && f->node->kind == NodeKind::kDevice;
}

int VirtualFs::open(const char* path, int flags) {
    if (!path) return -EINVAL;
    std::string norm;
    bool is_dir = false;
    int rc = normalise(path, norm, &is_dir);
    if (rc) return rc;

    std::lock_guard<std::recursive_mutex> lock(mu_);
    const Node* node = lookup(norm);
    if (!node) return -ENOENT;
    if (is_dir && node->kind != NodeKind::kDirectory) return -ENOTDIR;
    if (node->kind == NodeKind::kDirectory) return -EISDIR;
    if (node->kind == NodeKind::kSymlink) return -ELOOP;

    int acc = flags & O_ACCMODE;
    bool want_write = (acc == O_WRONLY || acc == O_RDWR);
    if (want_write && !node->writable) return -EACCES;

    int idx = -1;
    for (int i = 0; i < kMaxVFiles; i++) {
        if (!files_[(size_t)i].used) {
            idx = i;
            break;
        }
    }
    if (idx < 0) return -EMFILE;

    OpenFile& f = files_[(size_t)idx];
    f = OpenFile();
    f.node = node;
    f.flags = flags;
    f.path = norm;
    if (node->kind != NodeKind::kDevice) {
        std::string content;
        int need = render(node, norm, content);
        if (need < 0) return need;  // f stays unused (f = OpenFile() above)
        f.buf = std::move(content);
        if ((flags & O_TRUNC) && node->writable) f.buf.clear();
    }
    f.off = 0;
    f.used = true;
    return kVfdBase + idx;
}

ssize_t VirtualFs::read(int vfd, void* buf, size_t n) {
    if (!buf && n) return -EFAULT;
    std::lock_guard<std::recursive_mutex> lock(mu_);
    OpenFile* f = slot(vfd);
    if (!f) return -EBADF;
    if (f->node->kind == NodeKind::kDirectory) return -EISDIR;
    if ((f->flags & O_ACCMODE) == O_WRONLY) return -EBADF;
    // Devices carry no byte stream; ioctls are routed by the caller.
    if (f->node->kind == NodeKind::kDevice) return 0;
    if (n == 0 || f->off >= f->buf.size()) return 0;
    size_t avail = f->buf.size() - f->off;
    size_t cp = std::min(n, avail);
    std::memcpy(buf, f->buf.data() + f->off, cp);
    f->off += cp;
    return (ssize_t)cp;
}

ssize_t VirtualFs::write(int vfd, const void* buf, size_t n) {
    if (!buf && n) return -EFAULT;
    std::lock_guard<std::recursive_mutex> lock(mu_);
    OpenFile* f = slot(vfd);
    if (!f) return -EBADF;
    if (!f->node->writable || (f->flags & O_ACCMODE) == O_RDONLY) return -EBADF;
    if (f->node->kind == NodeKind::kDevice) {
        if (f->node->put) {
            int rc = f->node->put(*this, f->path, buf, n);
            if (rc < 0) return rc;
        }
        return (ssize_t)n;
    }
    if (n == 0) return 0;
    if (f->node->put) {
        int rc = f->node->put(*this, f->path, buf, n);
        if (rc < 0) return rc;
    }
    if (f->flags & O_APPEND) f->off = f->buf.size();
    if (f->off + n > f->buf.size()) f->buf.resize(f->off + n);
    std::memcpy(&f->buf[f->off], buf, n);
    f->off += n;
    return (ssize_t)n;
}

off_t VirtualFs::lseek(int vfd, off_t off, int whence) {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    OpenFile* f = slot(vfd);
    if (!f) return -EBADF;
    off_t base;
    switch (whence) {
        case SEEK_SET: base = 0; break;
        case SEEK_CUR: base = (off_t)f->off; break;
        case SEEK_END: base = (off_t)f->buf.size(); break;
        default: return -EINVAL;
    }
    off_t target = base + off;
    if (target < 0) return -EINVAL;
    f->off = (size_t)target;
    return target;
}

int VirtualFs::close(int vfd) {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    OpenFile* f = slot(vfd);
    if (!f) return -EBADF;
    *f = OpenFile();
    return 0;
}

int VirtualFs::readlink(const char* path, char* buf, size_t cap) {
    if (!path || !buf || cap == 0) return -EINVAL;
    std::string norm;
    if (normalise(path, norm, nullptr) != 0) return -ENOENT;
    std::lock_guard<std::recursive_mutex> lock(mu_);
    const Node* node = lookup(norm);
    if (!node) return -ENOENT;
    if (node->kind != NodeKind::kSymlink) return -EINVAL;
    std::string content;
    int need = render(node, norm, content);
    if (need < 0) return need;
    size_t stored = std::min(content.size(), cap - 1);
    std::memcpy(buf, content.data(), stored);
    buf[stored] = '\0';
    return (int)stored;
}

int VirtualFs::snapshot(const char* path, char* buf, size_t cap) {
    if (!path || !buf || cap == 0) return -EINVAL;
    std::string norm;
    if (normalise(path, norm, nullptr) != 0) return -ENOENT;
    std::lock_guard<std::recursive_mutex> lock(mu_);
    const Node* node = lookup(norm);
    if (!node) return -ENOENT;
    std::string content;
    int need = render(node, norm, content);
    if (need < 0) return need;
    size_t stored = std::min(content.size(), cap - 1);
    std::memcpy(buf, content.data(), stored);
    buf[stored] = '\0';
    return (int)stored;
}

}  // namespace openphone::guest
