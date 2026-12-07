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
// 11. Virtual filesystem (M2.4): VirtualFs serves synthetic /proc,
//     /sys and /dev nodes (meminfo, status with TracerPid 0, maps,
//     header-only /proc/net/tcp, /proc/self/exe readlink, writable
//     oom_score_adj/comm, lseek, virtual fd numbering) and refuses
//     non-virtual paths with -ENOENT.
// Exit code 0 = all PASS, 1 = any FAIL.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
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
#include "../native/vfs.h"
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

static void test_binder_refs() {
    std::printf("== binder: refcounting + death notifications + local binders ==\n");
    BinderRouter router;
    int32_t h = router.addService("test.refs", echo_handler);
    CHECK(h > 0, "addService test.refs -> handle %d", h);

    BinderRefCounts rc{};
    CHECK(!router.refCounts(h, &rc), "no refs before any acquire");
    CHECK(router.acquireRef(h, true), "acquire strong ref");
    CHECK(router.acquireRef(h, true), "acquire second strong ref");
    CHECK(router.acquireRef(h, false), "acquire weak ref");
    CHECK(router.refCounts(h, &rc) && rc.strong == 2 && rc.weak == 1,
          "refcounts strong=%d weak=%d (want 2/1)", rc.strong, rc.weak);
    CHECK(!router.acquireRef(424242, true), "acquire unknown handle fails");
    CHECK(!router.releaseRef(424242, true), "release unknown handle fails");
    CHECK(router.acquireRef(0, true), "acquire context-manager handle 0 works");
    CHECK(router.releaseRef(0, true), "release context-manager handle 0 works");

    // Death notification fires when the last strong ref is released.
    CHECK(router.requestDeathNotification(h, 0xdeadbeefULL),
          "request death notification cookie 0xdeadbeef");
    CHECK(router.requestDeathNotification(h, 0xdeadbeefULL),
          "duplicate death notification is idempotent");
    CHECK(router.releaseRef(h, true), "release one strong ref (1 left)");
    CHECK(router.takeDeadBinderEvents().empty(),
          "no dead event while a strong ref remains");
    CHECK(router.releaseRef(h, true), "release last strong ref");
    auto dead = router.takeDeadBinderEvents();
    CHECK(dead.size() == 1 && dead[0].first == h &&
              dead[0].second == 0xdeadbeefULL,
          "BR_DEAD_BINDER queued for handle %d cookie 0x%llx", h,
          dead.empty() ? 0ULL : (unsigned long long)dead[0].second);
    CHECK(router.takeDeadBinderEvents().empty(), "dead events drain once");
    CHECK(!router.releaseRef(h, true), "unbalanced strong release fails");
    CHECK(router.releaseRef(h, false), "release weak ref");
    CHECK(router.refCounts(h, &rc) && rc.strong == 0 && rc.weak == 0,
          "refcounts back to 0/0");

    // Clearing a notification before release suppresses the event.
    CHECK(router.acquireRef(h, true), "re-acquire strong ref");
    CHECK(router.requestDeathNotification(h, 0x1234ULL), "request cookie 0x1234");
    CHECK(router.clearDeathNotification(h, 0x1234ULL), "clear cookie 0x1234");
    CHECK(!router.clearDeathNotification(h, 0x1234ULL),
          "clearing a gone notification fails");
    CHECK(router.releaseRef(h, true), "release last strong ref again");
    CHECK(router.takeDeadBinderEvents().empty(),
          "cleared notification produces no dead event");

    // A guest-local binder object gets a handle; transactions to it
    // answer -ENOSYS until incoming delivery exists (M2.4).
    int32_t local = router.registerLocalBinder(0x1000, 0x2000);
    CHECK(local > 0 && local != h, "registerLocalBinder -> handle %d", local);
    CHECK(router.isLocalBinder(local), "isLocalBinder(%d)", local);
    CHECK(!router.isLocalBinder(h), "registered service is not a local binder");
    Parcel t;
    Parcel tr;
    CHECK(router.transact(local, 1, t, &tr) == -38,
          "transact to local binder -> -ENOSYS (no incoming delivery yet)");
}

static void test_binder_ioctl_refs() {
    std::printf("== binder: BINDER_WRITE_READ refcounting + death delivery ==\n");
    GuestInterposition interposition;
    CHECK(interposition.init(""), "GuestInterposition init for ioctl test");
    int32_t h = interposition.binder_router()->addService("test.ioctl", echo_handler);
    CHECK(h > 0, "addService test.ioctl -> handle %d", h);
    VirtualDeviceManager* mgr = interposition.manager();
    int fd = -1;
    CHECK(mgr->open_virtual("/dev/binder", O_RDWR, 0, &fd) && fd >= 0,
          "open_virtual(/dev/binder) -> fd %d", fd);

    // BC_ACQUIRE, BC_REQUEST_DEATH_NOTIFICATION, BC_RELEASE in one
    // write buffer; the release of the last strong ref must queue
    // BR_DEAD_BINDER + cookie into the same call's read buffer.
    // NOTE (2026-12-07): was wbuf[64]; the BC_TRANSACTION below
    // writes 4 + sizeof(test_binder_txn)=64 bytes, i.e. 68 total,
    // which overflowed the 64-byte buffer and aborted the suite
    // under _FORTIFY_SOURCE. Pre-existing bug, unrelated to the VFS
    // port; 128 bytes covers the largest write (68).
    uint8_t wbuf[128];
    size_t wp = 0;
    auto put_u32 = [&](uint32_t v) {
        std::memcpy(wbuf + wp, &v, 4);
        wp += 4;
    };
    put_u32(_IOW('c', 5, uint32_t));  // BC_ACQUIRE
    put_u32((uint32_t)h);
    // BC_REQUEST_DEATH_NOTIFICATION encodes the 12-byte packed
    // binder_handle_cookie (u32 handle + u64 cookie) in its number.
    struct __attribute__((packed)) HandleCookie {
        uint32_t handle;
        uint64_t cookie;
    };
    static_assert(sizeof(HandleCookie) == 12, "handle cookie is 12 bytes");
    put_u32(_IOW('c', 14, struct HandleCookie));
    put_u32((uint32_t)h);
    uint64_t cookie = 0x1122334455667788ULL;
    std::memcpy(wbuf + wp, &cookie, 8);
    wp += 8;
    put_u32(_IOW('c', 6, uint32_t));  // BC_RELEASE
    put_u32((uint32_t)h);
    uint8_t rbuf[256];
    std::memset(rbuf, 0, sizeof(rbuf));
    test_binder_write_read bwr{};
    bwr.write_size = wp;
    bwr.write_buffer = (uint64_t)wbuf;
    bwr.read_size = sizeof(rbuf);
    bwr.read_buffer = (uint64_t)rbuf;
    int ret = 0, err = 0;
    CHECK(mgr->ioctl_virtual(fd, TEST_BINDER_WRITE_READ, &bwr, &ret, &err) && ret == 0,
          "ioctl BINDER_WRITE_READ ref ops -> ret %d err %d", ret, err);
    CHECK(bwr.write_consumed == wp, "write_consumed %llu (want %zu)",
          (unsigned long long)bwr.write_consumed, wp);
    // Read buffer: [BR_DEAD_BINDER][cookie].
    uint32_t br = 0;
    std::memcpy(&br, rbuf, 4);
    uint64_t got_cookie = 0;
    std::memcpy(&got_cookie, rbuf + 4, 8);
    CHECK(bwr.read_consumed == 12 && br == _IO('r', 15) && got_cookie == cookie,
          "BR_DEAD_BINDER delivered, cookie 0x%llx (read_consumed %llu)",
          (unsigned long long)got_cookie, (unsigned long long)bwr.read_consumed);

    // Unknown handle in BC_ACQUIRE is rejected with EINVAL.
    wp = 0;
    put_u32(_IOW('c', 5, uint32_t));
    put_u32(424242u);
    std::memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = wp;
    bwr.write_buffer = (uint64_t)wbuf;
    bwr.read_size = sizeof(rbuf);
    bwr.read_buffer = (uint64_t)rbuf;
    CHECK(mgr->ioctl_virtual(fd, TEST_BINDER_WRITE_READ, &bwr, &ret, &err) &&
              ret == -1 && err == EINVAL,
          "BC_ACQUIRE unknown handle -> EINVAL (ret %d err %d)", ret, err);

    // BC_TRANSACTION carrying a flat_binder_object (type BINDER) in
    // its offsets array: the object must be translated to a handle
    // and the transaction still delivered.
    BinderRouter* router = interposition.binder_router();
    int before = router->localBinderCount();
    uint8_t obj[24];
    std::memset(obj, 0, sizeof(obj));
    uint32_t obj_type = 0x73626274;  // 'sbbt' BINDER_TYPE_BINDER
    std::memcpy(obj, &obj_type, 4);
    uint32_t obj_flags = 0x7f;
    std::memcpy(obj + 4, &obj_flags, 4);
    uint64_t obj_binder = 0x1000, obj_cookie = 0x2000;
    std::memcpy(obj + 8, &obj_binder, 8);
    std::memcpy(obj + 16, &obj_cookie, 8);
    uint32_t offsets[1] = {0};
    test_binder_txn txn{};
    txn.target = (uint64_t)(uint32_t)h;
    txn.code = 1001;  // echo handler: reads int32, returns it * 2
    txn.data_size = sizeof(obj);
    txn.offsets_size = sizeof(offsets);
    txn.data_buffer = (uint64_t)obj;
    txn.data_offsets = (uint64_t)offsets;
    wp = 0;
    put_u32(TEST_BC_TRANSACTION);
    std::memcpy(wbuf + wp, &txn, sizeof(txn));
    wp += sizeof(txn);
    std::memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = wp;
    bwr.write_buffer = (uint64_t)wbuf;
    bwr.read_size = sizeof(rbuf);
    bwr.read_buffer = (uint64_t)rbuf;
    CHECK(mgr->ioctl_virtual(fd, TEST_BINDER_WRITE_READ, &bwr, &ret, &err) && ret == 0,
          "ioctl BC_TRANSACTION with local object -> ret %d err %d", ret, err);
    CHECK(router->localBinderCount() == before + 1,
          "local binder registered (count %d -> %d)", before,
          router->localBinderCount());
    // Read buffer starts with BR_TRANSACTION_COMPLETE then BR_REPLY.
    uint32_t c0 = 0, c1 = 0;
    std::memcpy(&c0, rbuf, 4);
    std::memcpy(&c1, rbuf + 4, 4);
    CHECK(c0 == TEST_BR_TRANSACTION_COMPLETE && c1 == TEST_BR_REPLY,
          "reply is BR_TRANSACTION_COMPLETE + BR_REPLY");
    CHECK(mgr->close_virtual(fd), "close_virtual binder fd");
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
    using TipReadFn = ssize_t (*)(int, void*, size_t);
    using TipWriteFn = ssize_t (*)(int, const void*, size_t);
    using TipLseekFn = off_t (*)(int, off_t, int);
    using TipReadlinkFn = ssize_t (*)(const char*, char*, size_t);
    auto tip_open = reinterpret_cast<TipOpenFn>(lookup_symbol(lib, "tip_open"));
    auto tip_close = reinterpret_cast<TipCloseFn>(lookup_symbol(lib, "tip_close"));
    auto tip_ioctl = reinterpret_cast<TipIoctlFn>(lookup_symbol(lib, "tip_ioctl"));
    auto tip_mmap = reinterpret_cast<TipMmapFn>(lookup_symbol(lib, "tip_mmap"));
    auto tip_property_get = reinterpret_cast<TipPropGetFn>(lookup_symbol(lib, "tip_property_get"));
    auto tip_binder_get_service =
        reinterpret_cast<TipBinderGetFn>(lookup_symbol(lib, "tip_binder_get_service"));
    auto tip_syscall_openat =
        reinterpret_cast<TipSyscallOpenatFn>(lookup_symbol(lib, "tip_syscall_openat"));
    auto tip_read = reinterpret_cast<TipReadFn>(lookup_symbol(lib, "tip_read"));
    auto tip_write = reinterpret_cast<TipWriteFn>(lookup_symbol(lib, "tip_write"));
    auto tip_lseek = reinterpret_cast<TipLseekFn>(lookup_symbol(lib, "tip_lseek"));
    auto tip_readlink = reinterpret_cast<TipReadlinkFn>(lookup_symbol(lib, "tip_readlink"));
    CHECK(tip_open && tip_close && tip_ioctl && tip_mmap && tip_property_get &&
              tip_binder_get_service && tip_syscall_openat && tip_read && tip_write &&
              tip_lseek && tip_readlink,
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
    // M2.4: /proc is now VIRTUAL — the guest must never see host
    // /proc (it would leak host pids, maps and sockets). The open
    // returns a virtual fd and the read goes through the vfs hook.
    int mfd = tip_open("/proc/self/maps", O_RDONLY);
    CHECK(mfd >= 0x40000000, "open /proc/self/maps -> virtual fd 0x%x (not host)", mfd);
    if (mfd >= 0) {
        char mbuf[1024];
        ssize_t mn = tip_read(mfd, mbuf, sizeof(mbuf) - 1);
        CHECK(mn > 0, "read /proc/self/maps via vfs hook -> %zd bytes", mn);
        if (mn > 0) {
            mbuf[mn] = '\0';
            CHECK(std::strstr(mbuf, "app_process") != nullptr,
                  "virtual /proc/self/maps mentions app_process (not host maps)");
            CHECK(std::strstr(mbuf, "TracerPid") == nullptr,
                  "virtual /proc/self/maps has no host TracerPid line");
        }
        CHECK(tip_lseek(mfd, 0, SEEK_SET) == 0, "lseek virtual maps fd to 0 ok");
        tip_close(mfd);
    }
    int mifd = tip_open("/proc/meminfo", O_RDONLY);
    CHECK(mifd >= 0x40000000, "open /proc/meminfo -> virtual fd 0x%x", mifd);
    if (mifd >= 0) {
        char mibuf[512];
        ssize_t min = tip_read(mifd, mibuf, sizeof(mibuf) - 1);
        CHECK(min > 0, "read /proc/meminfo via vfs hook -> %zd bytes", min);
        if (min > 0) {
            mibuf[min] = '\0';
            CHECK(std::strstr(mibuf, "MemTotal:") != nullptr,
                  "virtual /proc/meminfo contains MemTotal:");
        }
        tip_close(mifd);
    }
    {
        char exe[256];
        ssize_t en = tip_readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        CHECK(en > 0, "readlink /proc/self/exe via vfs hook -> %zd bytes", en);
        if (en > 0) {
            exe[en] = '\0';
            CHECK(std::strcmp(exe, "/system/bin/app_process") == 0,
                  "virtual /proc/self/exe -> '%s'", exe);
        }
    }
    {
        // Writable node through the hooks: write oom_score_adj, then
        // a fresh open reads the new value back.
        int ofd = tip_open("/proc/self/oom_score_adj", O_RDWR);
        CHECK(ofd >= 0x40000000, "open /proc/self/oom_score_adj -> virtual fd 0x%x", ofd);
        if (ofd >= 0) {
            ssize_t wn = tip_write(ofd, "100", 3);
            CHECK(wn == 3, "write '100' to oom_score_adj via vfs hook -> %zd", wn);
            tip_close(ofd);
        }
        int ofd2 = tip_open("/proc/self/oom_score_adj", O_RDONLY);
        if (ofd2 >= 0) {
            char obuf[64];
            ssize_t on = tip_read(ofd2, obuf, sizeof(obuf) - 1);
            CHECK(on > 0, "re-read oom_score_adj -> %zd bytes", on);
            if (on > 0) {
                obuf[on] = '\0';
                CHECK(std::strstr(obuf, "100") != nullptr,
                      "oom_score_adj readback is '100' (got '%s')", obuf);
            }
            tip_close(ofd2);
        }
    }
    {
        errno = 0;
        int bad = tip_open("/proc/9999/maps", O_RDONLY);
        CHECK(bad < 0 && errno == ENOENT,
              "open /proc/9999/maps -> ENOENT (wrong pid never reaches host)");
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

static std::string read_vfd_to_string(VirtualFs& fs, int vfd) {
    std::string out;
    char buf[256];
    ssize_t n;
    while ((n = fs.read(vfd, buf, sizeof(buf))) > 0) out.append(buf, (size_t)n);
    return out;
}

static void test_virtual_fs() {
    std::printf("== virtual fs: /proc, /sys, /dev nodes ==\n");
    VirtualFs fs;
    GuestIdentity id;
    id.pid = 1234;
    id.uid = 10001;
    id.gid = 10001;
    id.package_name = "com.example.guest";
    id.process_name = "com.example.guest";
    id.rootfs = "/tmp/fake-rootfs";
    fs.init(id);
    CHECK(fs.ready(), "VirtualFs ready after init");
    CHECK(fs.node_count() == 39, "node_count() == 39 (got %d)", fs.node_count());

    // ---- path classification ----
    CHECK(fs.is_virtual_path("/proc/meminfo"), "/proc/meminfo is virtual");
    CHECK(fs.is_virtual_path("/proc/self/status"), "/proc/self/status is virtual");
    CHECK(fs.is_virtual_path("/dev/binder"), "/dev/binder is virtual");
    CHECK(fs.is_virtual_path("/sys/class"), "/sys/class is virtual");
    CHECK(fs.is_virtual_path("/proc/self/does-not-exist"),
          "unknown child of owned /proc is virtual (open gives -ENOENT, never host)");
    CHECK(!fs.is_virtual_path("/etc/hostname"), "/etc/hostname is not virtual");
    CHECK(!fs.is_virtual_path("/dev/binderX"), "/dev/binderX is not virtual");
    CHECK(!fs.is_virtual_path("proc/meminfo"), "relative path is not virtual");
    CHECK(!fs.is_virtual_path(nullptr), "null path is not virtual");

    // ---- /proc/meminfo: open/read, virtual fd numbering ----
    int mfd = fs.open("/proc/meminfo", O_RDONLY);
    CHECK(mfd >= 0x40000000, "open /proc/meminfo -> virtual fd 0x%x", (unsigned)mfd);
    int mfd2 = fs.open("/proc/meminfo", O_RDONLY);
    CHECK(mfd2 >= 0x40000000 && mfd2 != mfd,
          "second open /proc/meminfo -> distinct virtual fd 0x%x", (unsigned)mfd2);
    CHECK(fs.is_virtual_fd(mfd) && fs.is_virtual_fd(mfd2), "both fds are virtual");
    CHECK(!fs.is_virtual_fd(42), "host fd 42 is not virtual");
    std::string meminfo = read_vfd_to_string(fs, mfd);
    CHECK(meminfo.find("MemTotal:") != std::string::npos,
          "/proc/meminfo contains MemTotal: (%zu bytes)", meminfo.size());
    CHECK(meminfo.find("MemTotal:        7864320 kB") != std::string::npos,
          "MemTotal is the synthetic 7864320 kB");
    CHECK(fs.close(mfd) == 0 && fs.close(mfd2) == 0, "close meminfo fds ok");
    CHECK(!fs.is_virtual_fd(mfd), "closed fd is no longer virtual");
    CHECK(fs.read(mfd, nullptr, 0) == -EBADF || fs.close(mfd) == -EBADF,
          "use after close fails with -EBADF");

    // ---- /proc/self/status: anti-fingerprint fields ----
    int sfd = fs.open("/proc/self/status", O_RDONLY);
    CHECK(sfd >= 0x40000000, "open /proc/self/status -> virtual fd 0x%x", (unsigned)sfd);
    std::string status = read_vfd_to_string(fs, sfd);
    CHECK(status.find("TracerPid:\t0") != std::string::npos, "status TracerPid is 0");
    CHECK(status.find("Seccomp:\t0") != std::string::npos, "status Seccomp is 0");
    CHECK(status.find("NoNewPrivs:\t0") != std::string::npos, "status NoNewPrivs is 0");
    CHECK(status.find("Name:\tcom.example.guest") != std::string::npos,
          "status Name is the guest process name");
    CHECK(status.find("Pid:\t1234") != std::string::npos, "status Pid is the guest pid");
    CHECK(status.find("PPid:\t1") != std::string::npos, "status PPid is guest init (1)");
    CHECK(status.find("Uid:\t10001\t10001\t10001\t10001") != std::string::npos,
          "status Uid is the guest uid");
    CHECK(fs.close(sfd) == 0, "close status fd ok");

    // ---- /proc/self/maps + pid-gated wildcard ----
    int pfd = fs.open("/proc/self/maps", O_RDONLY);
    std::string maps = read_vfd_to_string(fs, pfd);
    CHECK(maps.find("/system/bin/app_process64") != std::string::npos,
          "maps lists /system/bin/app_process64");
    CHECK(maps.find("[heap]") != std::string::npos, "maps lists [heap]");
    CHECK(maps.find("/home/") == std::string::npos &&
              maps.find("0x7f") == std::string::npos,
          "maps leaks no host path or host address");
    CHECK(fs.close(pfd) == 0, "close maps fd ok");
    int pidfd = fs.open("/proc/1234/maps", O_RDONLY);
    CHECK(pidfd >= 0x40000000, "open /proc/<guest pid>/maps works (fd 0x%x)", (unsigned)pidfd);
    if (pidfd >= 0) fs.close(pidfd);
    CHECK(fs.open("/proc/9999/maps", O_RDONLY) == -ENOENT,
          "open /proc/<other pid>/maps -> -ENOENT (other pids invisible)");
    CHECK(fs.open("/proc/self/../self/maps", O_RDONLY) >= 0x40000000,
          "path normalisation collapses /proc/self/../self/maps");

    // ---- /proc/net/tcp: header only ----
    int tfd = fs.open("/proc/net/tcp", O_RDONLY);
    std::string tcp = read_vfd_to_string(fs, tfd);
    CHECK(tcp.find("local_address") != std::string::npos, "/proc/net/tcp has the header");
    CHECK(std::count(tcp.begin(), tcp.end(), '\n') == 1,
          "/proc/net/tcp is header-only (one line, no sockets)");
    CHECK(fs.close(tfd) == 0, "close tcp fd ok");

    // ---- readlink: /proc/self/exe and /proc/self/cwd ----
    char linkbuf[128] = "";
    int ln = fs.readlink("/proc/self/exe", linkbuf, sizeof(linkbuf));
    CHECK(ln == 23 && std::strcmp(linkbuf, "/system/bin/app_process") == 0,
          "readlink /proc/self/exe -> '%s' (%d bytes)", linkbuf, ln);
    ln = fs.readlink("/proc/self/cwd", linkbuf, sizeof(linkbuf));
    CHECK(ln > 0 && std::strcmp(linkbuf, "/data/data/com.example.guest") == 0,
          "readlink /proc/self/cwd -> '%s'", linkbuf);
    CHECK(fs.readlink("/proc/meminfo", linkbuf, sizeof(linkbuf)) == -EINVAL,
          "readlink on a regular node -> -EINVAL");
    CHECK(fs.readlink("/proc/self/nope", linkbuf, sizeof(linkbuf)) == -ENOENT,
          "readlink on a missing node -> -ENOENT");

    // ---- lseek ----
    int lfd = fs.open("/proc/meminfo", O_RDONLY);
    std::string full = read_vfd_to_string(fs, lfd);
    CHECK(fs.close(lfd) == 0, "close lfd ok");
    lfd = fs.open("/proc/meminfo", O_RDONLY);
    char head[11] = "";
    CHECK(fs.read(lfd, head, 10) == 10, "read 10 bytes of meminfo");
    CHECK(fs.lseek(lfd, 0, SEEK_SET) == 0, "lseek SET 0 -> 0");
    char head2[11] = "";
    CHECK(fs.read(lfd, head2, 10) == 10 && std::strcmp(head, head2) == 0,
          "re-read after SEEK_SET gives the same bytes ('%s')", head2);
    CHECK(fs.lseek(lfd, 0, SEEK_END) == (off_t)full.size(),
          "lseek END -> content length %zu", full.size());
    char c = 0;
    CHECK(fs.read(lfd, &c, 1) == 0, "read at EOF returns 0");
    CHECK(fs.lseek(lfd, 5, SEEK_CUR) == (off_t)full.size() + 5,
          "lseek CUR past EOF is allowed (offset %zu)", full.size() + 5);
    CHECK(fs.lseek(lfd, -1, SEEK_SET) == -EINVAL, "lseek to negative offset -> -EINVAL");
    CHECK(fs.lseek(lfd, 0, 99) == -EINVAL, "lseek with bad whence -> -EINVAL");
    CHECK(fs.close(lfd) == 0, "close lseek fd ok");

    // ---- open errors ----
    CHECK(fs.open("/etc/hostname", O_RDONLY) == -ENOENT,
          "open non-virtual path -> -ENOENT");
    CHECK(fs.open("/proc/self/does-not-exist", O_RDONLY) == -ENOENT,
          "open unknown /proc child -> -ENOENT");
    CHECK(fs.open("/proc", O_RDONLY) == -EISDIR, "open directory /proc -> -EISDIR");
    CHECK(fs.open("/proc/self/exe", O_RDONLY) == -ELOOP,
          "open symlink /proc/self/exe -> -ELOOP (use readlink)");
    CHECK(fs.open("/proc/meminfo", O_WRONLY) == -EACCES,
          "open read-only node O_WRONLY -> -EACCES");
    CHECK(fs.open("/proc/meminfo/", O_RDONLY) == -ENOTDIR,
          "open file with trailing slash -> -ENOTDIR");
    CHECK(fs.open("proc/meminfo", O_RDONLY) == -EINVAL, "open relative path -> -EINVAL");
    CHECK(fs.open("/dev/binderX", O_RDWR) == -ENOENT, "open /dev/binderX -> -ENOENT");

    // ---- access-mode errors on open fds ----
    int rofd = fs.open("/proc/meminfo", O_RDONLY);
    CHECK(fs.write(rofd, "x", 1) == -EBADF, "write to O_RDONLY fd -> -EBADF");
    CHECK(fs.close(rofd) == 0, "close ro fd ok");
    int wofd = fs.open("/proc/self/oom_score_adj", O_WRONLY);
    CHECK(fs.read(wofd, &c, 1) == -EBADF, "read from O_WRONLY fd -> -EBADF");
    CHECK(fs.close(wofd) == 0, "close wo fd ok");
    CHECK(fs.read(12345, &c, 1) == -EBADF, "read on bogus fd -> -EBADF");
    CHECK(fs.lseek(12345, 0, SEEK_SET) == -EBADF, "lseek on bogus fd -> -EBADF");
    CHECK(fs.close(12345) == -EBADF, "close on bogus fd -> -EBADF");

    // ---- /dev/binder: DEVICE node, no byte stream, ioctl stays elsewhere ----
    int bfd = fs.open("/dev/binder", O_RDWR);
    CHECK(bfd >= 0x40000000, "open /dev/binder -> virtual fd 0x%x", (unsigned)bfd);
    CHECK(fs.is_device_fd(bfd), "/dev/binder fd is a device fd");
    int nfd = fs.open("/proc/meminfo", O_RDONLY);
    CHECK(nfd >= 0x40000000 && !fs.is_device_fd(nfd), "meminfo fd is not a device fd");
    CHECK(fs.close(nfd) == 0, "close meminfo probe fd ok");
    CHECK(fs.read(bfd, &c, 1) == 0, "read on binder device fd returns 0 (no byte stream)");
    CHECK(fs.write(bfd, "x", 1) == 1, "write on binder device fd accepts bytes");
    CHECK(fs.close(bfd) == 0, "close binder fd ok");
    int hwfd = fs.open("/dev/hwbinder", O_RDWR);
    CHECK(hwfd >= 0x40000000 && fs.is_device_fd(hwfd), "open /dev/hwbinder -> device fd");
    if (hwfd >= 0) fs.close(hwfd);

    // ---- snapshot (render without opening) ----
    char snap[4096] = "";
    int sn = fs.snapshot("/proc/meminfo", snap, sizeof(snap));
    CHECK(sn > 0 && std::strstr(snap, "MemTotal:") != nullptr,
          "snapshot /proc/meminfo contains MemTotal: (%d bytes)", sn);
    sn = fs.snapshot("/proc/self/status", snap, sizeof(snap));
    CHECK(sn > 0 && std::strstr(snap, "TracerPid:\t0") != nullptr,
          "snapshot /proc/self/status contains TracerPid 0");
    sn = fs.snapshot("/proc/sys/kernel/osrelease", snap, sizeof(snap));
    CHECK(sn > 0 && std::strstr(snap, "5.10.0-android12-9") != nullptr,
          "snapshot osrelease -> '%s'", snap);
    sn = fs.snapshot("/proc/uptime", snap, sizeof(snap));
    CHECK(sn > 0, "snapshot /proc/uptime non-empty ('%s')", snap);
    sn = fs.snapshot("/sys/devices/virtual/misc/hwbinder/uevent", snap, sizeof(snap));
    CHECK(sn > 0 && std::strstr(snap, "DEVNAME=hwbinder") != nullptr &&
              std::strstr(snap, "MINOR=60") != nullptr,
          "snapshot hwbinder uevent names the device");
    sn = fs.snapshot("/proc/self/mounts", snap, sizeof(snap));
    CHECK(sn > 0 && std::strstr(snap, "/dev/binder") != nullptr,
          "snapshot mounts lists /dev/binder");
    sn = fs.snapshot("/proc/self/cmdline", snap, sizeof(snap));
    CHECK(sn > 0 && std::strstr(snap, "/system/bin/app_process64") != nullptr,
          "snapshot cmdline names app_process64");
    CHECK(fs.snapshot("/proc/self/nope", snap, sizeof(snap)) == -ENOENT,
          "snapshot missing node -> -ENOENT");
    CHECK(fs.snapshot("/dev/binder", snap, sizeof(snap)) == 0,
          "snapshot of a device node renders empty");

    // ---- writable nodes, on a fresh instance so the comm override
    //      does not change this instance's status Name above ----
    VirtualFs fs2;
    GuestIdentity id2 = id;
    fs2.init(id2);
    int ofd = fs2.open("/proc/self/oom_score_adj", O_RDWR);
    CHECK(ofd >= 0x40000000, "open oom_score_adj O_RDWR -> virtual fd");
    CHECK(fs2.write(ofd, "100\n", 4) == 4, "write '100' to oom_score_adj");
    CHECK(fs2.close(ofd) == 0, "close oom fd ok");
    ofd = fs2.open("/proc/self/oom_score_adj", O_RDONLY);
    std::string oom = read_vfd_to_string(fs2, ofd);
    CHECK(oom == "100\n", "re-opened oom_score_adj reads back '100' (got '%s')", oom.c_str());
    CHECK(fs2.close(ofd) == 0, "close oom fd ok");
    char adjbuf[64] = "";
    int an = fs2.snapshot("/proc/self/oom_adj", adjbuf, sizeof(adjbuf));
    CHECK(an > 0 && std::strcmp(adjbuf, "1\n") == 0,
          "oom_adj follows oom_score_adj (100*17/1000 -> '%s')", adjbuf);
    int badfd = fs2.open("/proc/self/oom_score_adj", O_RDWR);
    CHECK(fs2.write(badfd, "abc", 3) == -EINVAL, "write non-numeric oom value -> -EINVAL");
    CHECK(fs2.close(badfd) == 0, "close bad oom fd ok");
    int cfd = fs2.open("/proc/self/comm", O_RDWR);
    CHECK(fs2.write(cfd, "myguest\n", 8) == 8, "write 'myguest' to comm");
    CHECK(fs2.close(cfd) == 0, "close comm fd ok");
    char stbuf[8192] = "";
    int stn = fs2.snapshot("/proc/self/status", stbuf, sizeof(stbuf));
    CHECK(stn > 0 && std::strstr(stbuf, "Name:\tmyguest") != nullptr,
          "status Name follows the comm write");
    int cmdfd = fs2.open("/proc/self/comm", O_RDONLY);
    std::string comm = read_vfd_to_string(fs2, cmdfd);
    CHECK(comm == "myguest\n", "re-opened comm reads back 'myguest'");
    CHECK(fs2.close(cmdfd) == 0, "close comm fd ok");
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
    test_binder_refs();
    test_binder_ioctl_refs();
    test_interposition_load_library();
    test_interposition_shim();
    test_rootfs_redirect();
    test_timeout();
    test_virtual_fs();
    test_guest_init();
    // LAST: these install seccomp filters in this process (irreversible).
    test_syscall_trap();
    test_guest_init_kill_filter();
    std::printf("== %s (%d failure(s)) ==\n", g_failures == 0 ? "ALL PASS" : "FAILURES",
                g_failures);
    return g_failures == 0 ? 0 : 1;
}
