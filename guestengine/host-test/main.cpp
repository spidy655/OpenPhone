// OpenPhone Phase 2 (M2.2) — host test harness for the ELF loader and
// the user-space Binder stub. Runs on x86_64 Linux (this VM); the same
// native sources are cross-compiled for arm64-android by cross-check.sh
// and by the guestengine.yml CI workflow.
//
// Tests:
//  1. Loader: load + run test_guest (dynamic PIE) in a forked child;
//     expect stdout "GUEST-HELLO" and exit code 42.
//  2. Relocations: load_library() test_lib.so, apply relocations, call
//     test_call_via_ptr(40, 2) through the relocated function pointer;
//     expect 42.
//  3. Parcel: write/read round trip (int32/int64/String16/strong binder,
//     null string, null binder).
//  4. Binder router + channel: register "test.ping" service, transact
//     PING + a custom ECHO code over the socketpair transport; exercise
//     the virtual ServiceManager (getService / addService /
//     checkService / listServices / INTERFACE_TRANSACTION).
//  5. Interposition (load_library path): load libtest_interpose.so,
//     install GOT hooks, and prove open("/dev/binder") returns a
//     virtual fd, BINDER_VERSION succeeds via the stub, ashmem
//     open+mmap works, a property get returns a seeded value, and
//     host paths (/etc/hostname, /dev/null) are NOT intercepted.
//  6. Interposition (shim path): run test_guest_interpose (dynamic
//     PIE) through run_program_hooked(); ld.so relocates it, the shim
//     installs GOT hooks for every mapped image, and the guest's own
//     open/ioctl/mmap/property calls see the virtual devices.
//  7. Rootfs redirect (M2.3): a manager pointed at a fake rootfs
//     serves /system/build.prop and /init.rc from it, leaves host
//     paths and missing guest files alone.
//  8. Run timeout (M2.3): a non-exiting guest run with a 2s timeout
//     returns -2 after killing the guest process group.
//  9. Guest init (M2.4): the custom guest-mode init (guest_init.c)
//     verifies property 10 + build.prop + virtual /dev/binder and
//     exits 42 in --oneshot mode, using only allowlisted syscalls.
// 10. KILL-filter avoidance (M2.4, LAST): with a SECCOMP_RET_KILL
//     filter for every syscall the trap handler used to emulate,
//     the guest init still exits 42 — it never issues a blocked
//     call, so the Xiaomi-style KILL filter cannot kill it.
// Exit code 0 = all PASS, 1 = any FAIL.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#include "../native/binder.h"
#include "../native/elf_loader.h"
#include "../native/syscall_trap.h"
#include "../native/virt_devices.h"
#include "test_binder_common.h"

using namespace openphone::guest;

static int g_failures = 0;

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (cond) {                                                          \
            std::printf("PASS: ");                                           \
            std::printf(__VA_ARGS__);                                        \
            std::printf("\n");                                               \
        } else {                                                             \
            std::printf("FAIL: ");                                           \
            std::printf(__VA_ARGS__);                                        \
            std::printf("\n");                                               \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static void test_loader_run() {
    std::printf("== loader: run test_guest PIE ==\n");
    LoadedProgram prog = load_program("./test_guest",
                                      {"/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"});
    CHECK(prog.ok, "load_program(test_guest) ok (err=%s)", prog.error.c_str());
    if (!prog.ok) return;
    CHECK(prog.interp.ok, "interpreter loaded: %s", prog.interp.path.c_str());
    CHECK(prog.exec.entry != 0, "exec entry non-zero: 0x%lx",
          (unsigned long)prog.exec.entry);
    int status = run_program(prog, {"./test_guest"}, {});
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "guest exited 42 (status=0x%x)", (unsigned)status);
}

static void test_loader_staticpie() {
    std::printf("== loader: run static-PIE guest (no interpreter) ==\n");
    LoadedProgram prog = load_program("./test_guest_staticpie", {});
    CHECK(prog.ok, "load_program(test_guest_staticpie) ok (err=%s)", prog.error.c_str());
    if (!prog.ok) return;
    CHECK(!prog.interp.ok, "no interpreter for static-PIE");
    int status = run_program(prog, {"./test_guest_staticpie"}, {});
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "static-PIE guest exited 42 (status=0x%x)", (unsigned)status);
}

static void test_library_reloc() {
    std::printf("== loader: load_library + relocations ==\n");
    LoadedImage lib = load_library("./libtest_lib.so", {});
    CHECK(lib.ok, "load_library(libtest_lib.so) ok (err=%s)", lib.error.c_str());
    if (!lib.ok) return;
    uintptr_t fn = lookup_symbol(lib, "test_call_via_ptr");
    CHECK(fn != 0, "lookup test_call_via_ptr: 0x%lx", (unsigned long)fn);
    if (!fn) return;
    using CallFn = int (*)(int, int);
    int r = reinterpret_cast<CallFn>(fn)(40, 2);
    CHECK(r == 42, "call via relocated function pointer = %d (want 42)", r);
}

static void test_parcel() {
    std::printf("== binder: parcel round trip ==\n");
    Parcel p;
    p.writeInt32(-12345);
    p.writeInt64(0x1122334455667788LL);
    p.writeString16(u"hello-binder");
    p.writeNullString16();
    p.writeStrongBinder(7);
    p.writeStrongBinder(-1);
    p.writeBool(true);
    p.reset();
    int32_t i32 = 0;
    int64_t i64 = 0;
    std::u16string s;
    CHECK(p.readInt32(&i32) && i32 == -12345, "int32 round trip %d", i32);
    CHECK(p.readInt64(&i64) && i64 == 0x1122334455667788LL, "int64 round trip");
    CHECK(p.readString16(&s) && s == u"hello-binder", "string16 round trip");
    std::u16string nulls;
    CHECK(!p.readString16(&nulls), "null string16 reads as null");
    int32_t h = -99;
    CHECK(p.readStrongBinder(&h) && h == 7, "strong binder handle %d", h);
    CHECK(p.readStrongBinder(&h) && h == -1, "null binder reads as -1");
    bool b = false;
    CHECK(p.readBool(&b) && b, "bool round trip");
    int32_t extra = 0;
    CHECK(!p.readInt32(&extra), "truncated read fails cleanly");
}

static int32_t echo_handler(uint32_t code, Parcel& data, Parcel* reply) {
    if (code != 1001) return -22;
    int32_t v = 0;
    if (!data.readInt32(&v)) return -22;
    reply->writeInt32(v * 2);
    return 0;
}

static void test_binder_router_channel() {
    std::printf("== binder: router + socketpair channel + servicemanager ==\n");
    BinderRouter router;
    int32_t h = router.addService("test.ping", echo_handler);
    CHECK(h > 0, "addService test.ping -> handle %d", h);

    BinderChannel channel;
    CHECK(channel.ok(), "socketpair channel created");
    channel.start(&router);

    Parcel ping;
    Parcel reply;
    int32_t st = channel.transact(BinderRouter::kServiceManagerHandle,
                                  0x5f504e47 /* '_PNG' */, ping, &reply);
    CHECK(st == 0, "servicemanager PING over channel -> %d", st);

    Parcel iface;
    Parcel iface_reply;
    st = channel.transact(BinderRouter::kServiceManagerHandle,
                          0x5f544e46 /* '_NTF' */, iface, &iface_reply);
    std::u16string desc;
    CHECK(st == 0 && iface_reply.readString16(&desc) &&
              desc == u"android.os.IServiceManager",
          "servicemanager INTERFACE_TRANSACTION descriptor");

    Parcel get;
    get.writeString16(u"test.ping");
    Parcel get_reply;
    st = channel.transact(BinderRouter::kServiceManagerHandle, 1 /* GET_SERVICE */,
                          get, &get_reply);
    int32_t got = -99;
    CHECK(st == 0 && get_reply.readStrongBinder(&got) && got == h,
          "getService test.ping -> handle %d (want %d)", got, h);

    Parcel get_missing;
    get_missing.writeString16(u"no.such.service");
    Parcel get_missing_reply;
    st = channel.transact(BinderRouter::kServiceManagerHandle, 1, get_missing,
                          &get_missing_reply);
    int32_t got_missing = -99;
    CHECK(st == 0 && get_missing_reply.readStrongBinder(&got_missing) &&
              got_missing == -1,
          "getService missing service -> null binder");

    Parcel list;
    list.writeInt32(0);
    Parcel list_reply;
    st = channel.transact(BinderRouter::kServiceManagerHandle, 4 /* LIST_SERVICES */,
                          list, &list_reply);
    std::u16string first;
    CHECK(st == 0 && list_reply.readString16(&first) && first == u"test.ping",
          "listServices[0] == test.ping");

    Parcel echo;
    echo.writeInt32(21);
    Parcel echo_reply;
    st = channel.transact(h, 1001, echo, &echo_reply);
    int32_t doubled = 0;
    CHECK(st == 0 && echo_reply.readInt32(&doubled) && doubled == 42,
          "ECHO 21 -> %d over channel (want 42)", doubled);

    Parcel bad;
    Parcel bad_reply;
    st = channel.transact(424242, 1, bad, &bad_reply);
    CHECK(st != 0, "transact to unknown handle fails (status %d)", st);

    channel.stop();
}

static void test_interposition_load_library() {
    std::printf("== interposition: load_library + GOT hooks ==\n");
    // Lives for the rest of the process: the shim test below reuses
    // its router/channel (the server thread serves the guest child).
    static GuestInterposition interposition;
    CHECK(interposition.init(""), "GuestInterposition init (defaults)");
    interposition.properties()->load_from_string(
        "ro.test.prop=hello-virt\nro.build.version.release=10\n");
    int32_t svc_handle = interposition.binder_router()->addService("test.ping", echo_handler);
    CHECK(svc_handle > 0, "registered test.ping, handle %d", svc_handle);

    LoadedImage lib = load_library("./libtest_interpose.so", {});
    CHECK(lib.ok, "load_library(libtest_interpose.so) ok (err=%s)", lib.error.c_str());
    if (!lib.ok) return;
    CHECK(install_interposition_hooks(), "install_interposition_hooks()");

    using TipOpenFn = int (*)(const char*, int);
    using TipCloseFn = int (*)(int);
    using TipIoctlFn = long (*)(int, unsigned long, void*);
    using TipMmapFn = void* (*)(void*, size_t, int, int, int, off_t);
    using TipPropGetFn = int (*)(const char*, char*);
    using TipBinderGetFn = int (*)(int, const char*, int32_t*);
    using TipSyscallOpenatFn = long (*)(const char*, int);
    auto tip_open = reinterpret_cast<TipOpenFn>(lookup_symbol(lib, "tip_open"));
    auto tip_close = reinterpret_cast<TipCloseFn>(lookup_symbol(lib, "tip_close"));
    auto tip_ioctl = reinterpret_cast<TipIoctlFn>(lookup_symbol(lib, "tip_ioctl"));
    auto tip_mmap = reinterpret_cast<TipMmapFn>(lookup_symbol(lib, "tip_mmap"));
    auto tip_property_get = reinterpret_cast<TipPropGetFn>(lookup_symbol(lib, "tip_property_get"));
    auto tip_binder_get_service =
        reinterpret_cast<TipBinderGetFn>(lookup_symbol(lib, "tip_binder_get_service"));
    auto tip_syscall_openat =
        reinterpret_cast<TipSyscallOpenatFn>(lookup_symbol(lib, "tip_syscall_openat"));
    CHECK(tip_open && tip_close && tip_ioctl && tip_mmap && tip_property_get &&
              tip_binder_get_service && tip_syscall_openat,
          "all tip_* entry points resolved");

    // ---- virtual binder ----
    int bfd = tip_open("/dev/binder", O_RDWR);
    CHECK(bfd >= 0, "open /dev/binder -> virtual fd %d", bfd);
    int bfd2 = tip_open("/dev/binder", O_RDWR);
    CHECK(bfd2 >= 0 && bfd2 != bfd, "second open /dev/binder -> distinct fd %d", bfd2);
    int32_t ver = 0;
    CHECK(tip_ioctl(bfd, TEST_BINDER_VERSION, &ver) == 0 && ver == 8,
          "BINDER_VERSION -> %d (want 8)", ver);
    uint32_t max_threads = 15;
    CHECK(tip_ioctl(bfd, TEST_BINDER_SET_MAX_THREADS, &max_threads) == 0,
          "BINDER_SET_MAX_THREADS ok");
    int32_t zero = 0;
    CHECK(tip_ioctl(bfd, TEST_BINDER_SET_CONTEXT_MGR, &zero) == 0,
          "BINDER_SET_CONTEXT_MGR ok");
    void* vm = tip_mmap(nullptr, 1024 * 1024, PROT_READ, MAP_PRIVATE, bfd, 0);
    CHECK(vm != MAP_FAILED, "mmap on virtual binder fd ok (%p)", vm);
    int32_t got = -99;
    CHECK(tip_binder_get_service(bfd, "test.ping", &got) == 0 && got == svc_handle,
          "BC_TRANSACTION getService test.ping -> handle %d (want %d)", got, svc_handle);
    CHECK(tip_binder_get_service(bfd, "no.such.service", &got) == 0 && got == -1,
          "BC_TRANSACTION getService missing -> null binder");
    CHECK(tip_ioctl(bfd, 0xdeadbeef, nullptr) != 0 && errno == ENOTTY,
          "unknown binder ioctl -> ENOTTY (errno=%d)", errno);
    int hwfd = tip_open("/dev/hwbinder", O_RDWR);
    CHECK(hwfd >= 0, "open /dev/hwbinder -> virtual fd %d (separate domain)", hwfd);
    ver = 0;
    CHECK(tip_ioctl(hwfd, TEST_BINDER_VERSION, &ver) == 0 && ver == 8,
          "BINDER_VERSION on hwbinder -> %d", ver);

    // ---- ashmem ----
    int afd = tip_open("/dev/ashmem", O_RDWR);
    CHECK(afd >= 0, "open /dev/ashmem -> virtual fd %d", afd);
    char set_name[256] = "test-region";
    CHECK(tip_ioctl(afd, TEST_ASHMEM_SET_NAME, set_name) == 0, "ASHMEM_SET_NAME ok");
    char get_name[256] = "";
    CHECK(tip_ioctl(afd, TEST_ASHMEM_GET_NAME, get_name) == 0 &&
              std::strcmp(get_name, "test-region") == 0,
          "ASHMEM_GET_NAME -> '%s'", get_name);
    size_t asize = 8192;
    CHECK(tip_ioctl(afd, TEST_ASHMEM_SET_SIZE, &asize) == 0, "ASHMEM_SET_SIZE 8192 ok");
    CHECK(tip_ioctl(afd, TEST_ASHMEM_GET_SIZE, nullptr) == 8192,
          "ASHMEM_GET_SIZE -> 8192");
    CHECK(tip_ioctl(afd, TEST_ASHMEM_GET_PROT_MASK, nullptr) == 0x7,
          "ASHMEM_GET_PROT_MASK -> 0x7");
    char* am = static_cast<char*>(
        tip_mmap(nullptr, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, afd, 0));
    CHECK(am != MAP_FAILED, "mmap on ashmem fd ok (%p)", (void*)am);
    if (am != MAP_FAILED) {
        std::strcpy(am, "ashmem-ok");
        CHECK(std::strcmp(am, "ashmem-ok") == 0, "ashmem mmap write/read back ok");
        ::munmap(am, 8192);
    }

    // ---- properties ----
    int pfd = tip_open("/dev/__properties__", O_RDONLY);
    CHECK(pfd >= 0, "open /dev/__properties__ -> virtual fd %d", pfd);
    void* pm = tip_mmap(nullptr, 4096, PROT_READ, MAP_SHARED, pfd, 0);
    CHECK(pm != MAP_FAILED, "mmap on properties fd ok (%p)", pm);
    char value[128] = "";
    CHECK(tip_property_get("ro.test.prop", value) == 10 &&
              std::strcmp(value, "hello-virt") == 0,
          "__system_property_get ro.test.prop -> '%s'", value);
    CHECK(tip_property_get("ro.build.version.release", value) == 2 &&
              std::strcmp(value, "10") == 0,
          "__system_property_get ro.build.version.release -> '%s'", value);
    CHECK(tip_property_get("no.such.prop", value) == 0,
          "__system_property_get missing -> 0 (not found)");

    // ---- syscall() wrapper path ----
    long sfd = tip_syscall_openat("/dev/binder", O_RDWR);
    CHECK(sfd >= 0, "syscall(SYS_openat, /dev/binder) -> virtual fd %ld", sfd);

    // ---- host paths are NOT intercepted ----
    int hfd = tip_open("/etc/hostname", O_RDONLY);
    CHECK(hfd >= 0, "open /etc/hostname -> host fd %d (not intercepted)", hfd);
    if (hfd >= 0) {
        char c = 0;
        // /etc/hostname is empty on this VM; a read returning 0 still
        // proves the fd is a real host fd.
        CHECK(::read(hfd, &c, 1) >= 0, "read /etc/hostname via host fd ok");
        tip_close(hfd);
    }
    int mfd = tip_open("/proc/self/maps", O_RDONLY);
    CHECK(mfd >= 0, "open /proc/self/maps -> host fd %d (not intercepted)", mfd);
    if (mfd >= 0) {
        char c = 0;
        CHECK(::read(mfd, &c, 1) == 1, "read /proc/self/maps via host fd ok");
        tip_close(mfd);
    }
    int nfd = tip_open("/dev/null", O_RDONLY);
    CHECK(nfd >= 0, "open /dev/null -> host fd %d (not intercepted)", nfd);
    if (nfd >= 0) tip_close(nfd);
    errno = 0;
    int bad = tip_open("/dev/binderX", O_RDWR);
    CHECK(bad < 0 && errno == ENOENT, "open /dev/binderX -> ENOENT (not virtual)");

    // ---- close cleans the registry ----
    CHECK(tip_close(bfd) == 0, "close virtual binder fd ok");
    CHECK(tip_close(bfd2) == 0, "close second binder fd ok");
    CHECK(tip_close(hwfd) == 0, "close hwbinder fd ok");
    CHECK(tip_close(afd) == 0, "close ashmem fd ok");
    CHECK(tip_close(pfd) == 0, "close properties fd ok");
    if (sfd >= 0) tip_close((int)sfd);
    ver = 0;
    CHECK(tip_ioctl(bfd, TEST_BINDER_VERSION, &ver) != 0,
          "ioctl on closed virtual fd fails (no longer virtual)");
}

static void test_interposition_shim() {
    std::printf("== interposition: run_program_hooked shim guest ==\n");
    LoadedProgram prog = load_program("./test_guest_interpose",
                                      {"/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"});
    CHECK(prog.ok, "load_program(test_guest_interpose) ok (err=%s)", prog.error.c_str());
    if (!prog.ok) return;
    CHECK(prog.interp.ok, "interpreter loaded: %s", prog.interp.path.c_str());
    int status = run_program_hooked(prog, {"./test_guest_interpose"}, {});
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "shim guest exited 42 (status=0x%x)", (unsigned)status);
}

static void write_test_file(const std::string& path, const std::string& content) {
    FILE* f = std::fopen(path.c_str(), "w");
    if (f) {
        std::fwrite(content.data(), 1, content.size(), f);
        std::fclose(f);
    }
}

static std::string read_fd_to_string(int fd) {
    std::string out;
    char buf[256];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) out.append(buf, (size_t)n);
    return out;
}

static void test_rootfs_redirect() {
    std::printf("== interposition: rootfs path redirect (M2.3) ==\n");
    const std::string base = "/tmp/guestengine-rootfs-test";
    ::system("rm -rf /tmp/guestengine-rootfs-test");
    ::mkdir("/tmp/guestengine-rootfs-test", 0755);
    ::mkdir("/tmp/guestengine-rootfs-test/system", 0755);
    ::mkdir("/tmp/guestengine-rootfs-test/system/lib64", 0755);
    write_test_file(base + "/system/build.prop", "ro.build.version.release=10\n");
    write_test_file(base + "/init.rc", "# fake guest init.rc\n");
    write_test_file(base + "/system/lib64/libbase.so", "fake-libbase\n");

    VirtualDeviceManager mgr;
    int fd = -1;
    CHECK(!mgr.open_virtual("/system/build.prop", O_RDONLY, 0, &fd),
          "no redirect before set_rootfs_prefix");
    mgr.set_rootfs_prefix(base);
    CHECK(mgr.rootfs_prefix() == base, "rootfs_prefix() returns the set prefix");

    fd = -1;
    CHECK(mgr.open_virtual("/system/build.prop", O_RDONLY, 0, &fd) && fd >= 0,
          "open /system/build.prop -> redirected fd %d", fd);
    if (fd >= 0) {
        CHECK(read_fd_to_string(fd) == "ro.build.version.release=10\n",
              "redirected build.prop content is the rootfs one");
        ::close(fd);
    }
    fd = -1;
    CHECK(mgr.open_virtual("/init.rc", O_RDONLY, 0, &fd) && fd >= 0,
          "open /init.rc -> redirected fd %d", fd);
    if (fd >= 0) ::close(fd);
    fd = -1;
    CHECK(mgr.open_virtual("/system/lib64/libbase.so", O_RDONLY, 0, &fd) && fd >= 0,
          "open /system/lib64/libbase.so -> redirected fd %d", fd);
    if (fd >= 0) ::close(fd);
    fd = -1;
    CHECK(mgr.openat_virtual(AT_FDCWD, "/system/build.prop", O_RDONLY, 0, &fd) && fd >= 0,
          "openat /system/build.prop -> redirected fd %d", fd);
    if (fd >= 0) ::close(fd);
    // Not redirectable: host paths, missing guest files, relative paths.
    fd = -1;
    CHECK(!mgr.open_virtual("/etc/hostname", O_RDONLY, 0, &fd),
          "open /etc/hostname -> not redirected");
    fd = -1;
    CHECK(!mgr.open_virtual("/system/no-such-file.so", O_RDONLY, 0, &fd),
          "open missing guest file -> not redirected (falls through)");
    fd = -1;
    CHECK(!mgr.open_virtual("/proc/self/maps", O_RDONLY, 0, &fd),
          "open /proc/self/maps -> not redirected");
    fd = -1;
    CHECK(!mgr.open_virtual("system/build.prop", O_RDONLY, 0, &fd),
          "relative guest path -> not redirected");
    ::system("rm -rf /tmp/guestengine-rootfs-test");
}

static void test_timeout() {
    std::printf("== loader: run timeout kills a non-exiting guest ==\n");
    LoadedProgram prog = load_program("./test_guest_sleep", {});
    CHECK(prog.ok, "load_program(test_guest_sleep) ok (err=%s)", prog.error.c_str());
    if (!prog.ok) return;
    CHECK(!prog.interp.ok, "no interpreter for static-PIE sleep guest");
    int status = run_program(prog, {"./test_guest_sleep"}, {}, 2);
    CHECK(status == -2, "run_program with 2s timeout returns -2 (got %d)", status);
}

// M2.4: the custom guest init in --oneshot mode. Runs through
// run_program_hooked like the real phone flow, with the active
// interposition manager pointed at a fake rootfs whose build.prop
// says release 10. The guest's __system_property_get is weak and
// absent on glibc, so this exercises the build.prop fallback +
// virtual /dev/binder open; the phone run exercises the hooked
// property API as well.
static void test_guest_init() {
    std::printf("== guest init (M2.4): --oneshot verifies and exits 42 ==\n");
    const std::string base = "/tmp/guestengine-guestinit-test";
    ::system("rm -rf /tmp/guestengine-guestinit-test");
    ::mkdir("/tmp/guestengine-guestinit-test", 0755);
    ::mkdir("/tmp/guestengine-guestinit-test/system", 0755);
    write_test_file(base + "/system/build.prop", "ro.build.version.release=10\n");
    VirtualDeviceManager* mgr = active_manager();
    CHECK(mgr != nullptr, "active interposition manager exists");
    if (mgr) mgr->set_rootfs_prefix(base);
    LoadedProgram prog = load_program("./guest_init",
                                      {"/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"});
    CHECK(prog.ok, "load_program(guest_init) ok (err=%s)", prog.error.c_str());
    if (!prog.ok) return;
    CHECK(prog.interp.ok, "interpreter loaded: %s", prog.interp.path.c_str());
    int status = run_program_hooked(prog, {"./guest_init", "--oneshot"}, {});
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "guest init --oneshot exited 42 (status=0x%x)", (unsigned)status);
}

// M2.4: the avoidance proof. Installs a SECCOMP_RET_KILL filter for
// every syscall the trap handler used to emulate (the exact set in
// syscall_trap.cpp), then runs the guest init again. Under a KILL
// filter there is no handler to save a guest that issues one of
// these — the phone proved that on 2026-12-08 — so exit 42 here
// means the init genuinely never makes a blocked call. Must run
// after test_syscall_trap (filters stack; the most recently
// installed is evaluated first, so KILL wins over the earlier TRAP
// filter for mount) and must be LAST: the filter is irreversible
// in this process.
static void test_guest_init_kill_filter() {
    std::printf("== guest init (M2.4): survives SECCOMP_RET_KILL filter ==\n");
    static const long blocked[] = {
        SYS_mount, SYS_umount2, SYS_pivot_root, SYS_reboot,
        SYS_swapon, SYS_swapoff, SYS_mknod, SYS_mknodat,
        SYS_setns, SYS_unshare, SYS_sethostname, SYS_setdomainname,
        SYS_chroot, SYS_init_module, SYS_finit_module, SYS_delete_module,
        SYS_kexec_load, SYS_kexec_file_load, SYS_open_by_handle_at,
        SYS_name_to_handle_at, SYS_perf_event_open, SYS_bpf, SYS_ptrace,
        SYS_process_vm_readv, SYS_process_vm_writev, SYS_keyctl,
        SYS_add_key, SYS_request_key, SYS_quotactl, SYS_acct,
        SYS_vhangup, SYS_syslog, SYS_io_setup, SYS_io_destroy,
        SYS_io_submit, SYS_io_cancel, SYS_io_getevents, SYS_userfaultfd,
        SYS_seccomp, SYS_close_range,
    };
    std::vector<sock_filter> filter;
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              (unsigned int)offsetof(struct seccomp_data, nr)));
    for (long nr : blocked) {
        filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)nr, 0, 1));
        filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL));
    }
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    struct sock_fprog prog = {
        .len = (unsigned short)filter.size(),
        .filter = filter.data(),
    };
    CHECK(::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0,
          "prctl(PR_SET_SECCOMP, KILL blocked syscalls)");
    LoadedProgram gprog = load_program("./guest_init",
                                       {"/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"});
    CHECK(gprog.ok, "load_program(guest_init) ok under KILL filter (err=%s)",
          gprog.error.c_str());
    if (!gprog.ok) return;
    int status = run_program_hooked(gprog, {"./guest_init", "--oneshot"}, {});
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "guest init --oneshot exited 42 under KILL filter (status=0x%x)",
          (unsigned)status);
    ::system("rm -rf /tmp/guestengine-guestinit-test");
}

static void test_syscall_trap() {
    std::printf("== syscall trap: SIGSYS emulation under seccomp TRAP filter ==\n");
    // Install a seccomp filter in THIS process that traps SYS_mount
    // with SECCOMP_RET_TRAP — the same mechanism as the Android app
    // filter — then prove the handler emulates it instead of dying.
    // This test must run LAST: the filter is inherited by every child
    // forked afterwards and cannot be removed from this process.
    const std::string trap_log = "/tmp/guestengine-trap.log";
    ::unlink(trap_log.c_str());
    set_syscall_trap_log_path(trap_log);
    CHECK(install_syscall_trap_handler(), "install_syscall_trap_handler()");
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (unsigned int)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mount, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    CHECK(::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0,
          "prctl(PR_SET_NO_NEW_PRIVS)");
    CHECK(::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0,
          "prctl(PR_SET_SECCOMP, TRAP mount)");
    // In-process: a raw mount syscall is trapped and emulated to 0
    // instead of killing the process with SIGSYS.
    long r = ::syscall(SYS_mount, "tmpfs", "/tmp/guestengine-mount-test",
                       "tmpfs", 0, nullptr);
    CHECK(r == 0, "raw syscall(SYS_mount) trapped+emulated -> %ld (want 0)", r);
    // Guest path: test_guest_mount calls mount() through glibc inside
    // a loader-forked child (which installs the handler itself via
    // install_guest_fault_handler) and must exit 42.
    LoadedProgram mprog = load_program("./test_guest_mount",
                                       {"/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu"});
    CHECK(mprog.ok, "load_program(test_guest_mount) ok (err=%s)", mprog.error.c_str());
    if (mprog.ok) {
        int status = run_program(mprog, {"./test_guest_mount"}, {});
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
              "guest mount() emulated, exited 42 (status=0x%x)", (unsigned)status);
    }
    // The trap log recorded the calls (in-process + guest).
    FILE* f = std::fopen(trap_log.c_str(), "r");
    std::string logged;
    if (f) {
        char buf[1024];
        size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
        std::fclose(f);
        if (n > 0) logged.assign(buf, n);
    }
    CHECK(logged.find("mount") != std::string::npos,
          "trap log names the trapped syscall (found %zu bytes)", logged.size());
    CHECK(logged.find("ret=0") != std::string::npos,
          "trap log shows emulated ret=0");
}

int main() {
    set_log_fn([](int level, const char* msg) {
        std::fprintf(stderr, "[test log %d] %s\n", level, msg);
    });
    test_loader_run();
    test_loader_staticpie();
    test_library_reloc();
    test_parcel();
    test_binder_router_channel();
    test_interposition_load_library();
    test_interposition_shim();
    test_rootfs_redirect();
    test_timeout();
    test_guest_init();
    // LAST: these install seccomp filters in this process (irreversible).
    test_syscall_trap();
    test_guest_init_kill_filter();
    std::printf("== %s (%d failure(s)) ==\n", g_failures == 0 ? "ALL PASS" : "FAILURES",
                g_failures);
    return g_failures == 0 ? 0 : 1;
}
