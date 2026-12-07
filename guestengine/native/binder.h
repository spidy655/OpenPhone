// OpenPhone Phase 2 (M2.2) — user-space Binder stub.
//
// A minimal, clean-room re-implementation of the Binder *protocol*
// (parcel encoding + transaction routing + a virtual ServiceManager),
// NOT the kernel driver. The real Binder driver (/dev/binder) is a
// Linux kernel driver; here its role is played by a socketpair-based
// transport (BinderChannel) plus an in-process router (BinderRouter).
// This mirrors what the design calls "virtual /dev/binder (socketpair
// + parcel router)" in docs/PHASE2-BOOT-SPEC.md.
//
// Wire format (from public AOSP 10 frameworks/native libbinder):
//  - Parcel: little-endian; int32/int64; String16 = int32 length
//    (UTF-16 code units, -1 = null) + units + terminating 0 unit,
//    padded to a 4-byte boundary; strong binder = 24-byte
//    flat_binder_object { u32 type, u32 flags, u64 binder, u64 cookie }.
//    type BINDER_TYPE_HANDLE = 'shdt' (0x73687464), null = type 0.
//  - IServiceManager codes (AOSP 10): GET_SERVICE=1, CHECK_SERVICE=2,
//    ADD_SERVICE=3, LIST_SERVICES=4; INTERFACE_TRANSACTION='NTF'.
//  - Transaction codes: FIRST_CALL_TRANSACTION=1,
//    PING_TRANSACTION='_PNG', INTERFACE_TRANSACTION='_NTF'.
//  - Channel framing: [u32 code][u32 flags][u32 data_len][data...]
//    -> reply [i32 status][u32 reply_len][reply...].
//
// What it does NOT do yet:
//  - No file-descriptor passing (no SCM_RIGHTS), no oneway async
//    delivery, no thread pool — transactions are synchronous
//    request/reply. Refcounting and death notifications ARE tracked
//    (BinderRouter::acquireRef/releaseRef/requestDeathNotification,
//    adapted from the user-supplied vphone-oss clean-room skeleton's
//    node/ref tables — see docs/PHASE2-VPHONE-OSS.md); a local binder
//    object published by the guest gets a handle, but incoming
//    transactions to it are answered -ENOSYS until server-side
//    delivery exists (M2.4).
//  - No ioctl emulation in this file: that lives in virt_devices.cpp
//    (handle_binder_ioctl parses BINDER_WRITE_READ / BC_* and routes
//    through BinderChannel to this router).

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace openphone::guest {

// ---- Parcel ---------------------------------------------------------
// Minimal Binder parcel: write/read int32, int64, String16 (UTF-16),
// strong-binder handles. Data is little-endian, as on the wire.
class Parcel {
public:
    Parcel() = default;
    explicit Parcel(std::vector<uint8_t> data) : data_(std::move(data)) {}

    // Writers (append).
    void writeInt32(int32_t v);
    void writeInt64(int64_t v);
    void writeString16(const std::u16string& s);  // -1 length == null not used; use writeNullString16
    void writeNullString16();                      // length -1
    void writeStrongBinder(int32_t handle);        // -1 == null binder
    void writeBool(bool b) { writeInt32(b ? 1 : 0); }

    // Readers (advance pos_; return false on truncation).
    bool readInt32(int32_t* out);
    bool readInt64(int64_t* out);
    bool readString16(std::u16string* out);  // false on null or truncation
    bool readStrongBinder(int32_t* handle_out);  // false on truncation; null -> -1
    bool readBool(bool* out) {
        int32_t v = 0;
        if (!readInt32(&v)) return false;
        *out = v != 0;
        return true;
    }

    const std::vector<uint8_t>& data() const { return data_; }
    size_t size() const { return data_.size(); }
    size_t position() const { return pos_; }
    void setPosition(size_t p) { pos_ = p; }
    void reset() { pos_ = 0; }

private:
    void append(const void* src, size_t n);
    void pad4();
    bool take(void* dst, size_t n);
    std::vector<uint8_t> data_;
    size_t pos_ = 0;
};

// ---- Router ---------------------------------------------------------
// A service handler: transact(code, data, reply) -> 0 on success.
using ServiceHandler = std::function<int32_t(uint32_t code, Parcel& data, Parcel* reply)>;

// Reference counts for one handle, mirroring the kernel driver's
// binder_ref (strong/weak counts per node). The driver tracks these
// from BC_ACQUIRE/BC_RELEASE (strong) and BC_INCREFS/BC_DECREFS
// (weak); when the last strong ref goes away it fires any death
// notification registered for the handle (BR_DEAD_BINDER).
struct BinderRefCounts {
    int32_t strong = 0;
    int32_t weak = 0;
};

class BinderRouter {
public:
    static constexpr int32_t kServiceManagerHandle = 0;

    // Register a service under a handle. Handles are allocated from 1 up.
    int32_t addService(const std::string& name, ServiceHandler handler);
    bool hasService(const std::string& name) const;
    int32_t handleFor(const std::string& name) const;
    std::vector<std::string> listServices() const;

    // Reference counting (BC_ACQUIRE/BC_RELEASE/BC_INCREFS/BC_DECREFS).
    // Handle 0 (the context manager) is always valid. Returns false
    // when the handle is unknown. Releasing the last strong ref fires
    // any death notification registered for the handle (see below).
    bool acquireRef(int32_t handle, bool strong);
    bool releaseRef(int32_t handle, bool strong);
    bool refCounts(int32_t handle, BinderRefCounts* out) const;

    // Death notifications (BC_REQUEST/CLEAR_DEATH_NOTIFICATION).
    // Returns false when the handle is unknown.
    bool requestDeathNotification(int32_t handle, uint64_t cookie);
    bool clearDeathNotification(int32_t handle, uint64_t cookie);
    // Drain death events queued by releaseRef: each entry is
    // (handle, cookie); the caller writes BR_DEAD_BINDER + cookie
    // into the next BINDER_WRITE_READ read buffer for them.
    std::vector<std::pair<int32_t, uint64_t>> takeDeadBinderEvents();

    // Register a local binder object published by the guest: a
    // flat_binder_object of type BINDER_TYPE_BINDER seen in a
    // transaction's offsets array. The driver assigns it a handle so
    // later transactions can address it; until incoming delivery
    // exists it is backed by a stub handler that logs and returns
    // -ENOSYS. Returns the new handle, or -1.
    int32_t registerLocalBinder(uint64_t binder, uint64_t cookie);
    bool isLocalBinder(int32_t handle) const;
    int localBinderCount() const;

    // Route one transaction. Handles the virtual ServiceManager
    // (handle 0) internally; everything else goes to the registered
    // handler. Returns 0 on success, negative errno-style on failure
    // (e.g. -ENOENT for unknown handle, -EINVAL for bad parcel).
    int32_t transact(int32_t handle, uint32_t code, Parcel& data, Parcel* reply);

    // Descriptor returned for INTERFACE_TRANSACTION on handle 0.
    static const char* serviceManagerDescriptor() { return "android.os.IServiceManager"; }

private:
    int32_t transactServiceManager(uint32_t code, Parcel& data, Parcel* reply);
    mutable std::mutex mu_;
    std::map<std::string, int32_t> by_name_;
    std::map<int32_t, ServiceHandler> by_handle_;
    std::map<int32_t, std::string> names_;
    std::map<int32_t, BinderRefCounts> refs_;
    // handle -> cookies with a live death notification.
    std::map<int32_t, std::vector<uint64_t>> death_notifications_;
    // Queued (handle, cookie) pairs whose BR_DEAD_BINDER is due.
    std::vector<std::pair<int32_t, uint64_t>> dead_events_;
    std::map<int32_t, std::pair<uint64_t, uint64_t>> local_binders_;
    int32_t next_handle_ = 1;
};

// ---- Channel --------------------------------------------------------
// Synchronous request/reply transport over a Unix socketpair, standing
// in for the /dev/binder ioctl pair (BC_TRANSACTION / BR_REPLY).
// The server runs a thread that reads frames, routes them through a
// BinderRouter, and writes replies. The client side is used by guest
// code (via the interposition layer, later) or by tests.
class BinderChannel {
public:
    // Creates a socketpair; server thread starts on start(router).
    BinderChannel();
    ~BinderChannel();
    BinderChannel(const BinderChannel&) = delete;
    BinderChannel& operator=(const BinderChannel&) = delete;

    // Start the server thread routing through `router`. Thread-safe to
    // call once.
    void start(BinderRouter* router);
    void stop();

    // Client-side synchronous transaction. Returns 0 on success and
    // fills `reply` (position reset to 0).
    int32_t transact(int32_t handle, uint32_t code, const Parcel& data, Parcel* reply);

    bool ok() const { return client_fd_ >= 0; }

    // Client end of the socketpair. The interposition layer dups this
    // fd per open("/dev/binder") so each virtual binder fd is an
    // independent descriptor to the same channel.
    int client_fd() const { return client_fd_; }

private:
    void serverLoop();
    int fds_[2] = {-1, -1};  // [0] server, [1] client
    int client_fd_ = -1;
    int server_fd_ = -1;
    BinderRouter* router_ = nullptr;
    bool running_ = false;
    // Server thread handle, opaque to avoid <thread> in the header.
    void* thread_ = nullptr;
};

}  // namespace openphone::guest
