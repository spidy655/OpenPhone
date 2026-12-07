// OpenPhone Phase 2 (M2.2, part A) — end-to-end guest for the shim path.
//
// A dynamically linked PIE guest, run by the host test through
// run_program_hooked(): the host ld.so relocates it, the shim installs
// GOT hooks for every mapped image, and then main() runs with the
// virtual devices in place. Each failure step returns a distinct exit
// code; success exits 42 (via _exit, like test_guest.c — returning
// from main faults in ld.so _dl_fini on this path, a known loader
// issue unrelated to interposition).
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "test_binder_common.h"

// __system_property_get is imported from libtest_prop.so (the
// stand-in for bionic libc, which defines it in real AOSP). The call
// goes through the PLT/GOT, so the shim patches the GOT slot to the
// PropertyStore hook and the call below returns the seeded value.
// It must NOT be defined here: a locally defined stub would be
// called directly (no GOT slot) and could not be hooked.
extern int __system_property_get(const char* name, char* value);

static int binder_get_service(int fd, const char* name, int32_t* handle_out) {
    uint8_t parcel[256];
    size_t parcel_len = test_build_get_service(parcel, name);
    uint8_t write_buf[512];
    size_t wpos = 0;
    uint32_t cmd = TEST_BC_TRANSACTION;
    memcpy(write_buf + wpos, &cmd, 4);
    wpos += 4;
    struct test_binder_txn txn;
    memset(&txn, 0, sizeof(txn));
    txn.target = 0;
    txn.code = 1;
    txn.data_size = parcel_len;
    txn.data_buffer = (uint64_t)(uintptr_t)parcel;
    memcpy(write_buf + wpos, &txn, sizeof(txn));
    wpos += sizeof(txn);
    uint8_t read_buf[1024];
    struct test_binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = wpos;
    bwr.write_buffer = (uint64_t)(uintptr_t)write_buf;
    bwr.read_size = sizeof(read_buf);
    bwr.read_buffer = (uint64_t)(uintptr_t)read_buf;
    if (ioctl(fd, TEST_BINDER_WRITE_READ, &bwr) != 0) return -1;
    size_t rpos = 0;
    uint32_t rcmd = 0;
    memcpy(&rcmd, read_buf + rpos, 4);
    rpos += 4;
    if (rcmd != TEST_BR_TRANSACTION_COMPLETE) return -1;
    memcpy(&rcmd, read_buf + rpos, 4);
    rpos += 4;
    if (rcmd != TEST_BR_REPLY) return -1;
    struct test_binder_txn rtxn;
    memcpy(&rtxn, read_buf + rpos, sizeof(rtxn));
    rpos += sizeof(rtxn);
    if (rtxn.data_size < 24) return -1;
    const uint8_t* rp = (const uint8_t*)(uintptr_t)rtxn.data_buffer;
    uint32_t type = 0;
    uint64_t binder = 0;
    memcpy(&type, rp, 4);
    memcpy(&binder, rp + 8, 8);
    if (type == 0) {
        *handle_out = -1;
        return 0;
    }
    if (type != 0x73687464) return -1;
    *handle_out = (int32_t)(uint32_t)binder;
    return 0;
}

int main(void) {
    // 1. Virtual binder open + version.
    int bfd = open("/dev/binder", O_RDWR);
    if (bfd < 0) {
        printf("guest: open /dev/binder failed: %s\n", strerror(errno));
        _exit(1);
    }
    int32_t ver = 0;
    if (ioctl(bfd, TEST_BINDER_VERSION, &ver) != 0) _exit(2);
    if (ver != 8) {
        printf("guest: binder version %d, want 8\n", ver);
        _exit(3);
    }
    // 2. Binder mmap (driver hands out a buffer region).
    void* vm = mmap(NULL, 1024 * 1024, PROT_READ, MAP_PRIVATE, bfd, 0);
    if (vm == MAP_FAILED) _exit(4);
    // 3. Binder transaction: getService("test.ping") must return the
    // handle the supervisor registered; a missing service is a null
    // binder, not a transport error.
    int32_t h = -99;
    if (binder_get_service(bfd, "test.ping", &h) != 0) _exit(5);
    if (h <= 0) {
        printf("guest: getService test.ping -> %d\n", h);
        _exit(6);
    }
    if (binder_get_service(bfd, "no.such.service", &h) != 0) _exit(7);
    if (h != -1) _exit(8);
    // 4. Ashmem: set size, mmap, write, read back.
    int afd = open("/dev/ashmem", O_RDWR);
    if (afd < 0) _exit(9);
    size_t asize = 4096;
    if (ioctl(afd, TEST_ASHMEM_SET_SIZE, &asize) != 0) _exit(10);
    int got_size = ioctl(afd, TEST_ASHMEM_GET_SIZE, 0);
    if (got_size != 4096) _exit(11);
    char* am = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, afd, 0);
    if (am == MAP_FAILED) _exit(12);
    strcpy(am, "ashmem-ok");
    if (strcmp(am, "ashmem-ok") != 0) _exit(13);
    // 5. Properties via the bionic API name.
    char value[128];
    int len = __system_property_get("ro.build.version.release", value);
    if (len != 2 || strcmp(value, "10") != 0) {
        printf("guest: ro.build.version.release len=%d value='%s'\n", len, value);
        _exit(14);
    }
    if (__system_property_get("no.such.prop", value) != 0) _exit(15);
    // 6. The syscall() wrapper path is hooked too.
    int sfd = (int)syscall(SYS_openat, AT_FDCWD, "/dev/binder", O_RDWR);
    if (sfd < 0) _exit(16);
    // 7. Host paths are NOT intercepted.
    int hfd = open("/etc/hostname", O_RDONLY);
    if (hfd < 0) _exit(17);
    // /etc/hostname is empty on this VM, so read a host file that is
    // guaranteed non-empty instead.
    int mfd = open("/proc/self/maps", O_RDONLY);
    if (mfd < 0) _exit(17);
    char first = 0;
    if (read(mfd, &first, 1) != 1) _exit(18);
    int nfd = open("/dev/null", O_RDONLY);
    if (nfd < 0) _exit(19);
    int bfd2 = open("/dev/binderX", O_RDWR);
    if (bfd2 >= 0 || errno != ENOENT) _exit(20);

    printf("guest: virtual binder+ashmem+props OK\n");
    fflush(stdout);
    _exit(42);
}
