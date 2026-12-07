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
//  - No file-descriptor passing (no SCM_RIGHTS), no death
//    notifications, no refcounting, no oneway async delivery, no
//    thread pool — transactions are synchronous request/reply.
//  - No ioctl emulation: guest code that opens the real /dev/binder
//    still talks to the host driver. Routing guest Binder traffic
//    here requires the syscall-interposition layer (next M2.2 step).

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

class BinderRouter {
public:
    static constexpr int32_t kServiceManagerHandle = 0;

    // Register a service under a handle. Handles are allocated from 1 up.
    int32_t addService(const std::string& name, ServiceHandler handler);
    bool hasService(const std::string& name) const;
    int32_t handleFor(const std::string& name) const;
    std::vector<std::string> listServices() const;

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
