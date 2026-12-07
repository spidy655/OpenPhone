// OpenPhone Phase 2 (M2.2) — user-space Binder stub implementation.
// See binder.h for wire format and limits.
#include "binder.h"

#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <thread>

#include "elf_loader.h"

namespace openphone::guest {
namespace {

// Transaction codes (AOSP 10, frameworks/native/include/binder/IBinder.h).
constexpr uint32_t kFirstCallTransaction = 0x00000001;
constexpr uint32_t kPingTransaction = 0x5f504e47;       // '_PNG'
constexpr uint32_t kInterfaceTransaction = 0x5f544e46;  // '_NTF'
// IServiceManager codes (AOSP 10, frameworks/native/libs/binder/IServiceManager.cpp).
constexpr uint32_t kGetService = 1;
constexpr uint32_t kCheckService = 2;
constexpr uint32_t kAddService = 3;
constexpr uint32_t kListServices = 4;

// flat_binder_object types (AOSP 10, include/binder/IBinder.h).
constexpr uint32_t kBinderTypeHandle = 0x73687464;  // 'shdt'
constexpr uint32_t kFlatBinderFlagAcceptsFds = 0x100;

bool write_all(int fd, const void* buf, size_t n) {
    const auto* p = static_cast<const uint8_t*>(buf);
    while (n > 0) {
        ssize_t w = ::write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += w;
        n -= (size_t)w;
    }
    return true;
}

bool read_all(int fd, void* buf, size_t n) {
    auto* p = static_cast<uint8_t*>(buf);
    while (n > 0) {
        ssize_t r = ::read(fd, p, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;  // EOF
        p += r;
        n -= (size_t)r;
    }
    return true;
}

std::u16string utf8_to_utf16(const std::string& s) {
    std::u16string out;
    for (unsigned char c : s) out.push_back(static_cast<char16_t>(c));
    return out;
}

std::string utf16_to_utf8(const std::u16string& s) {
    std::string out;
    for (char16_t c : s) out.push_back(static_cast<char>(c & 0xff));
    return out;
}

}  // namespace

// ---- Parcel ---------------------------------------------------------

void Parcel::append(const void* src, size_t n) {
    const auto* p = static_cast<const uint8_t*>(src);
    data_.insert(data_.end(), p, p + n);
}

void Parcel::pad4() {
    while (data_.size() % 4 != 0) data_.push_back(0);
}

bool Parcel::take(void* dst, size_t n) {
    if (pos_ + n > data_.size()) return false;
    std::memcpy(dst, data_.data() + pos_, n);
    pos_ += n;
    return true;
}

void Parcel::writeInt32(int32_t v) { append(&v, 4); }
void Parcel::writeInt64(int64_t v) { append(&v, 8); }

void Parcel::writeString16(const std::u16string& s) {
    writeInt32((int32_t)s.size());
    for (char16_t c : s) {
        uint16_t u = (uint16_t)c;
        append(&u, 2);
    }
    append("\0\0", 2);  // terminating null unit
    pad4();
}

void Parcel::writeNullString16() { writeInt32(-1); }

void Parcel::writeStrongBinder(int32_t handle) {
    struct FlatBinderObject {
        uint32_t type;
        uint32_t flags;
        uint64_t binder;
        uint64_t cookie;
    } obj{};
    if (handle < 0) {
        obj.type = 0;  // null binder (simplified encoding, see binder.h)
    } else {
        obj.type = kBinderTypeHandle;
        obj.flags = 0x7f | kFlatBinderFlagAcceptsFds;
        obj.binder = (uint64_t)(uint32_t)handle;
        obj.cookie = 0;
    }
    append(&obj, sizeof(obj));
}

bool Parcel::readInt32(int32_t* out) { return take(out, 4); }
bool Parcel::readInt64(int64_t* out) { return take(out, 8); }

bool Parcel::readString16(std::u16string* out) {
    int32_t len = 0;
    if (!readInt32(&len)) return false;
    if (len < 0) return false;  // null string
    if (len > 1 << 20) return false;
    out->clear();
    for (int32_t i = 0; i < len; ++i) {
        uint16_t u = 0;
        if (!take(&u, 2)) return false;
        out->push_back((char16_t)u);
    }
    uint16_t nul = 0;
    if (!take(&nul, 2)) return false;
    pos_ = (pos_ + 3) & ~3u;  // align to 4
    return true;
}

bool Parcel::readStrongBinder(int32_t* handle_out) {
    struct FlatBinderObject {
        uint32_t type;
        uint32_t flags;
        uint64_t binder;
        uint64_t cookie;
    } obj{};
    if (!take(&obj, sizeof(obj))) return false;
    if (obj.type == 0) {
        *handle_out = -1;
        return true;
    }
    if (obj.type != kBinderTypeHandle) return false;
    *handle_out = (int32_t)(uint32_t)obj.binder;
    return true;
}

// ---- Router ---------------------------------------------------------

int32_t BinderRouter::addService(const std::string& name, ServiceHandler handler) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = by_name_.find(name);
    if (it != by_name_.end()) {
        by_handle_[it->second] = std::move(handler);
        return it->second;
    }
    int32_t handle = next_handle_++;
    by_name_[name] = handle;
    names_[handle] = name;
    by_handle_[handle] = std::move(handler);
    log_msg(LOG_INFO, "binder: registered service %s handle=%d", name.c_str(), handle);
    return handle;
}

bool BinderRouter::hasService(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mu_);
    return by_name_.find(name) != by_name_.end();
}

// ---- Reference counting + death notifications ----------------------
// Adapted from the node/ref tables in the user-supplied vphone-oss
// clean-room skeleton (src/userkernel/vbinder.c): the kernel driver
// keeps a strong/weak count per node and fires BR_DEAD_BINDER when
// the last strong ref is released. Our router is the node table here.

bool BinderRouter::acquireRef(int32_t handle, bool strong) {
    std::lock_guard<std::mutex> lock(mu_);
    if (handle == kServiceManagerHandle || by_handle_.count(handle)) {
        auto& rc = refs_[handle];  // default-constructs 0/0
        if (strong) rc.strong += 1;
        else rc.weak += 1;
        return true;
    }
    return false;
}

bool BinderRouter::releaseRef(int32_t handle, bool strong) {
    std::lock_guard<std::mutex> lock(mu_);
    if (handle != kServiceManagerHandle && !by_handle_.count(handle)) return false;
    auto it = refs_.find(handle);
    if (it == refs_.end()) return false;  // nothing acquired: unbalanced release
    BinderRefCounts& rc = it->second;
    if (strong) {
        if (rc.strong <= 0) return false;
        rc.strong -= 1;
        if (rc.strong == 0) {
            // Last strong ref gone: queue BR_DEAD_BINDER for every
            // live death notification on this handle.
            auto dit = death_notifications_.find(handle);
            if (dit != death_notifications_.end()) {
                for (uint64_t cookie : dit->second) {
                    dead_events_.push_back({handle, cookie});
                }
                death_notifications_.erase(dit);
            }
        }
    } else {
        if (rc.weak <= 0) return false;
        rc.weak -= 1;
    }
    return true;
}

bool BinderRouter::refCounts(int32_t handle, BinderRefCounts* out) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = refs_.find(handle);
    if (it == refs_.end()) return false;
    *out = it->second;
    return true;
}

bool BinderRouter::requestDeathNotification(int32_t handle, uint64_t cookie) {
    std::lock_guard<std::mutex> lock(mu_);
    if (handle != kServiceManagerHandle && !by_handle_.count(handle)) return false;
    auto& cookies = death_notifications_[handle];
    for (uint64_t c : cookies) {
        if (c == cookie) return true;  // already registered
    }
    cookies.push_back(cookie);
    return true;
}

bool BinderRouter::clearDeathNotification(int32_t handle, uint64_t cookie) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = death_notifications_.find(handle);
    if (it == death_notifications_.end()) return false;
    auto& cookies = it->second;
    for (size_t i = 0; i < cookies.size(); ++i) {
        if (cookies[i] == cookie) {
            cookies.erase(cookies.begin() + (long)i);
            if (cookies.empty()) death_notifications_.erase(it);
            return true;
        }
    }
    return false;
}

std::vector<std::pair<int32_t, uint64_t>> BinderRouter::takeDeadBinderEvents() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::pair<int32_t, uint64_t>> out;
    out.swap(dead_events_);
    return out;
}

int32_t BinderRouter::registerLocalBinder(uint64_t binder, uint64_t cookie) {
    std::lock_guard<std::mutex> lock(mu_);
    int32_t handle = next_handle_++;
    local_binders_[handle] = {binder, cookie};
    // Stub handler until incoming delivery exists (M2.4): the guest
    // object lives in the guest process, so a transaction addressed
    // to it cannot be served from the supervisor yet.
    by_handle_[handle] = [handle](uint32_t code, Parcel& data, Parcel* reply) {
        (void)code;
        (void)data;
        (void)reply;
        log_msg(LOG_ERROR,
                "binder: transact to guest-local binder handle=%d "
                "(no incoming delivery yet)",
                handle);
        return -38;  // -ENOSYS
    };
    return handle;
}

bool BinderRouter::isLocalBinder(int32_t handle) const {
    std::lock_guard<std::mutex> lock(mu_);
    return local_binders_.count(handle) != 0;
}

int BinderRouter::localBinderCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return (int)local_binders_.size();
}

int32_t BinderRouter::handleFor(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = by_name_.find(name);
    return it == by_name_.end() ? -1 : it->second;
}

std::vector<std::string> BinderRouter::listServices() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    for (const auto& kv : by_name_) out.push_back(kv.first);
    return out;
}

int32_t BinderRouter::transact(int32_t handle, uint32_t code, Parcel& data, Parcel* reply) {
    if (handle == kServiceManagerHandle) {
        return transactServiceManager(code, data, reply);
    }
    ServiceHandler handler;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = by_handle_.find(handle);
        if (it == by_handle_.end()) {
            log_msg(LOG_ERROR, "binder: transact to unknown handle %d", handle);
            return -2;  // -ENOENT
        }
        handler = it->second;
    }
    if (code == kPingTransaction) return 0;
    if (code == kInterfaceTransaction) {
        std::string name;
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = names_.find(handle);
            name = it == names_.end() ? "" : it->second;
        }
        reply->writeString16(utf8_to_utf16(name));
        return 0;
    }
    return handler(code, data, reply);
}

int32_t BinderRouter::transactServiceManager(uint32_t code, Parcel& data, Parcel* reply) {
    if (code == kInterfaceTransaction) {
        reply->writeString16(utf8_to_utf16(serviceManagerDescriptor()));
        return 0;
    }
    if (code == kPingTransaction) return 0;
    // Real libbinder (BpServiceManager) writes the interface token
    // first: [String16 "android.os.IServiceManager"][String16 name].
    // The host tests send just [String16 name]. Accept both: read the
    // first string; if it is the descriptor, read the next as the name.
    // (This is what the generated BnServiceManager does via
    // CHECK_INTERFACE, except it rejects a missing token outright.)
    std::u16string name16;
    auto read_name = [&]() -> bool {
        std::u16string first;
        if (!data.readString16(&first)) return false;
        name16 = first;
        if (first == utf8_to_utf16(serviceManagerDescriptor())) {
            if (!data.readString16(&name16)) return false;
        }
        return true;
    };
    if (code == kGetService || code == kCheckService) {
        if (!read_name()) return -22;  // -EINVAL
        std::string name = utf16_to_utf8(name16);
        int32_t handle = handleFor(name);
        if (code == kGetService) {
            log_msg(LOG_DEBUG, "binder: servicemanager getService %s -> %d",
                    name.c_str(), handle);
        }
        reply->writeStrongBinder(handle);
        return 0;
    }
    if (code == kAddService) {
        if (!read_name()) return -22;
        int32_t handle = -1;
        if (!data.readStrongBinder(&handle)) return -22;
        bool allow_isolated = false;
        data.readBool(&allow_isolated);
        (void)allow_isolated;
        std::string name = utf16_to_utf8(name16);
        // The binder object for the service was registered out-of-band
        // (addService) in this stub; here we just confirm the name is
        // known. A full implementation would adopt the passed handle.
        if (!hasService(name)) {
            log_msg(LOG_ERROR, "binder: addService for unknown service %s", name.c_str());
            return -2;
        }
        return 0;
    }
    if (code == kListServices) {
        int32_t start = 0;
        // [token][int32 start] from libbinder, or just [int32 start].
        size_t saved_pos = data.position();
        std::u16string maybe_token;
        if (data.readString16(&maybe_token) &&
            maybe_token == utf8_to_utf16(serviceManagerDescriptor())) {
            data.readInt32(&start);
        } else {
            data.setPosition(saved_pos);
            data.readInt32(&start);
        }
        auto names = listServices();
        if (start < 0 || (size_t)start >= names.size()) {
            reply->writeNullString16();
            return 0;
        }
        reply->writeString16(utf8_to_utf16(names[(size_t)start]));
        return 0;
    }
    log_msg(LOG_ERROR, "binder: servicemanager unknown code %u", code);
    return -22;
}

// ---- Channel ----------------------------------------------------------

BinderChannel::BinderChannel() {
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds_) == 0) {
        server_fd_ = fds_[0];
        client_fd_ = fds_[1];
    } else {
        fds_[0] = fds_[1] = -1;
    }
}

BinderChannel::~BinderChannel() { stop(); }

void BinderChannel::start(BinderRouter* router) {
    router_ = router;
    running_ = true;
    auto* th = new std::thread([this] { serverLoop(); });
    thread_ = th;
}

void BinderChannel::stop() {
    if (!running_ && thread_ == nullptr) {
        if (client_fd_ >= 0) ::close(client_fd_);
        if (server_fd_ >= 0) ::close(server_fd_);
        client_fd_ = server_fd_ = -1;
        return;
    }
    running_ = false;
    if (server_fd_ >= 0) ::shutdown(server_fd_, SHUT_RDWR);
    if (client_fd_ >= 0) ::shutdown(client_fd_, SHUT_RDWR);
    if (thread_) {
        auto* th = static_cast<std::thread*>(thread_);
        if (th->joinable()) th->join();
        delete th;
        thread_ = nullptr;
    }
    if (client_fd_ >= 0) ::close(client_fd_);
    if (server_fd_ >= 0) ::close(server_fd_);
    client_fd_ = server_fd_ = -1;
}

void BinderChannel::serverLoop() {
    while (running_) {
        struct Header {
            uint32_t handle;
            uint32_t code;
            uint32_t flags;
            uint32_t data_len;
        } hdr{};
        if (!read_all(server_fd_, &hdr, sizeof(hdr))) break;
        if (hdr.data_len > 16 * 1024 * 1024) break;
        std::vector<uint8_t> buf(hdr.data_len);
        if (hdr.data_len > 0 && !read_all(server_fd_, buf.data(), buf.size())) break;
        Parcel data(std::move(buf));
        Parcel reply;
        int32_t status = -22;
        if (router_) status = router_->transact((int32_t)hdr.handle, hdr.code, data, &reply);
        struct ReplyHeader {
            int32_t status;
            uint32_t reply_len;
        } rh{status, (uint32_t)reply.size()};
        if (!write_all(server_fd_, &rh, sizeof(rh))) break;
        if (!reply.data().empty() &&
            !write_all(server_fd_, reply.data().data(), reply.data().size()))
            break;
    }
}

int32_t BinderChannel::transact(int32_t handle, uint32_t code, const Parcel& data,
                                Parcel* reply) {
    if (client_fd_ < 0) return -9;  // -EBADF
    struct Header {
        uint32_t handle;
        uint32_t code;
        uint32_t flags;
        uint32_t data_len;
    } hdr{(uint32_t)handle, code, 0, (uint32_t)data.size()};
    if (!write_all(client_fd_, &hdr, sizeof(hdr))) return -32;  // -EPIPE
    if (!data.data().empty() &&
        !write_all(client_fd_, data.data().data(), data.data().size()))
        return -32;
    struct ReplyHeader {
        int32_t status;
        uint32_t reply_len;
    } rh{};
    if (!read_all(client_fd_, &rh, sizeof(rh))) return -32;
    if (rh.reply_len > 16 * 1024 * 1024) return -22;
    std::vector<uint8_t> buf(rh.reply_len);
    if (rh.reply_len > 0 && !read_all(client_fd_, buf.data(), buf.size())) return -32;
    *reply = Parcel(std::move(buf));
    reply->reset();
    return rh.status;
}

}  // namespace openphone::guest
