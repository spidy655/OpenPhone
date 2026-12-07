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
// Exit code 0 = all PASS, 1 = any FAIL.
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "../native/binder.h"
#include "../native/elf_loader.h"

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

int main() {
    set_log_fn([](int level, const char* msg) {
        std::fprintf(stderr, "[test log %d] %s\n", level, msg);
    });
    test_loader_run();
    test_loader_staticpie();
    test_library_reloc();
    test_parcel();
    test_binder_router_channel();
    std::printf("== %s (%d failure(s)) ==\n", g_failures == 0 ? "ALL PASS" : "FAILURES",
                g_failures);
    return g_failures == 0 ? 0 : 1;
}
