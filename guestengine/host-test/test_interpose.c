// OpenPhone Phase 2 (M2.2, part A) — interposition test library.
//
// Loaded with load_library() by the host test, then its GOT slots are
// patched by install_interposition_hooks(). Every function below calls
// a libc function through its PLT, so the test proves the hook
// mechanism itself: without the patch these calls hit the host libc,
// with it they go through the virtual devices.
//
// __system_property_get is defined here as a stub returning 0 (not
// found); after patching, calls to it return the seeded property
// values from the PropertyStore instead. (Host glibc has no such
// symbol, so the stub is what makes the symbol exist to be patched.)
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "test_binder_common.h"

int __system_property_get(const char* name, char* value) {
    (void)name;
    if (value) value[0] = 0;
    return 0;  // not found (unhooked behaviour)
}

int tip_open(const char* path, int flags) {
    return open(path, flags);
}

int tip_open_mode(const char* path, int flags, int mode) {
    return open(path, flags, mode);
}

int tip_close(int fd) {
    return close(fd);
}

// M2.4: PLT wrappers for the virtual-filesystem hooks — read/write/
// lseek/readlink on a virtual fd (>= 0x40000000) are diverted to
// the vfs; on a host fd they pass through unchanged.
ssize_t tip_read(int fd, void* buf, size_t n) {
    return read(fd, buf, n);
}

ssize_t tip_write(int fd, const void* buf, size_t n) {
    return write(fd, buf, n);
}

off_t tip_lseek(int fd, off_t off, int whence) {
    return lseek(fd, off, whence);
}

ssize_t tip_readlink(const char* path, char* buf, size_t cap) {
    return readlink(path, buf, cap);
}

long tip_ioctl(int fd, unsigned long req, void* arg) {
    return ioctl(fd, req, arg);
}

void* tip_mmap(void* addr, size_t len, int prot, int flags, int fd, off_t off) {
    return mmap(addr, len, prot, flags, fd, off);
}

int tip_property_get(const char* name, char* value) {
    return __system_property_get(name, value);
}

long tip_syscall_openat(const char* path, int flags) {
    // Goes through the hooked "syscall" PLT symbol.
    return syscall(SYS_openat, AT_FDCWD, path, flags);
}

// Issue a binder GET_SERVICE transaction over a virtual binder fd
// (BINDER_WRITE_READ with one BC_TRANSACTION) and parse the reply.
// Returns 0 on success and sets *handle_out (the service handle, or
// -1 when the service does not exist). Returns -1 on transport error.
int tip_binder_get_service(int fd, const char* name, int32_t* handle_out) {
    uint8_t parcel[256];
    size_t parcel_len = test_build_get_service(parcel, name);

    uint8_t write_buf[512];
    size_t wpos = 0;
    uint32_t cmd = TEST_BC_TRANSACTION;
    memcpy(write_buf + wpos, &cmd, 4);
    wpos += 4;
    struct test_binder_txn txn;
    memset(&txn, 0, sizeof(txn));
    txn.target = 0;  // handle 0 = servicemanager
    txn.code = 1;    // GET_SERVICE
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
    if (bwr.read_consumed < 4 + 4 + sizeof(struct test_binder_txn)) return -1;

    size_t rpos = 0;
    uint32_t rcmd = 0;
    memcpy(&rcmd, read_buf + rpos, 4);
    rpos += 4;
    if (rcmd != TEST_BR_TRANSACTION_COMPLETE) return -1;
    memcpy(&rcmd, read_buf + rpos, 4);
    rpos += 4;
    if (rcmd == TEST_BR_FAILED_REPLY) return -2;  // transport error
    if (rcmd != TEST_BR_REPLY) return -1;
    struct test_binder_txn rtxn;
    memcpy(&rtxn, read_buf + rpos, sizeof(rtxn));
    rpos += sizeof(rtxn);
    if (rtxn.data_size < 24) return -1;
    // The reply parcel bytes follow the transaction struct in the read
    // buffer; data_buffer points at them.
    const uint8_t* rp = (const uint8_t*)(uintptr_t)rtxn.data_buffer;
    uint32_t type = 0, flags = 0;
    uint64_t binder = 0, cookie = 0;
    memcpy(&type, rp, 4);
    memcpy(&flags, rp + 4, 4);
    memcpy(&binder, rp + 8, 8);
    memcpy(&cookie, rp + 16, 8);
    (void)flags;
    (void)cookie;
    if (type == 0) {
        *handle_out = -1;  // null binder: service not registered
        return 0;
    }
    if (type != 0x73687464) return -1;  // 'shdt' = BINDER_TYPE_HANDLE
    *handle_out = (int32_t)(uint32_t)binder;
    return 0;
}
