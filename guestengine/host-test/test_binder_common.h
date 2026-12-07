// Shared binder/ashmem protocol bits for the interposition test
// programs (test_interpose.c, test_guest_interpose.c). Values are
// computed with the _IO* macros from the struct sizes, exactly like
// the kernel UAPI header (aosp/bionic/libc/kernel/uapi/linux/
// android/binder.h and ashmem.h), so a wrong struct size would
// produce a wrong command number here too.
#ifndef TEST_BINDER_COMMON_H
#define TEST_BINDER_COMMON_H

#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>

struct test_binder_write_read {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};

struct test_binder_txn {
    uint64_t target;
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

#define TEST_BC_TRANSACTION _IOW('c', 0, struct test_binder_txn)
#define TEST_BR_REPLY _IOR('r', 3, struct test_binder_txn)
#define TEST_BR_TRANSACTION_COMPLETE _IO('r', 6)
#define TEST_BR_FAILED_REPLY _IO('r', 17)
#define TEST_BINDER_WRITE_READ _IOWR('b', 1, struct test_binder_write_read)
#define TEST_BINDER_VERSION _IOWR('b', 9, int32_t)
#define TEST_BINDER_SET_MAX_THREADS _IOW('b', 5, uint32_t)
#define TEST_BINDER_SET_CONTEXT_MGR _IOW('b', 7, int32_t)

#define TEST_ASHMEM_SET_NAME _IOW(0x77, 1, char[256])
#define TEST_ASHMEM_GET_NAME _IOR(0x77, 2, char[256])
#define TEST_ASHMEM_SET_SIZE _IOW(0x77, 3, size_t)
#define TEST_ASHMEM_GET_SIZE _IO(0x77, 4)
#define TEST_ASHMEM_SET_PROT_MASK _IOW(0x77, 5, unsigned long)
#define TEST_ASHMEM_GET_PROT_MASK _IO(0x77, 6)

// Minimal parcel writer (ASCII only): String16 = int32 length +
// UTF-16 units + null unit, padded to 4 bytes.
static inline void test_parcel_put_u32(uint8_t* buf, size_t* pos, uint32_t v) {
    memcpy(buf + *pos, &v, 4);
    *pos += 4;
}

static inline void test_parcel_put_string16(uint8_t* buf, size_t* pos, const char* s) {
    size_t len = strlen(s);
    test_parcel_put_u32(buf, pos, (uint32_t)len);
    for (size_t i = 0; i < len; ++i) {
        uint16_t u = (uint16_t)(unsigned char)s[i];
        memcpy(buf + *pos, &u, 2);
        *pos += 2;
    }
    uint16_t nul = 0;
    memcpy(buf + *pos, &nul, 2);
    *pos += 2;
    while (*pos % 4 != 0) buf[(*pos)++] = 0;
}

// Build a GET_SERVICE transaction parcel: [interface token][name].
static inline size_t test_build_get_service(uint8_t* buf, const char* name) {
    size_t pos = 0;
    test_parcel_put_string16(buf, &pos, "android.os.IServiceManager");
    test_parcel_put_string16(buf, &pos, name);
    return pos;
}

#endif  // TEST_BINDER_COMMON_H
