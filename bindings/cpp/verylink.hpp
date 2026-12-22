#ifndef VERYLINK_CPP_HPP
#define VERYLINK_CPP_HPP

#include <vlink/vlink.h>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// Single owner thread, including destruction. Keep the node alive while using
// sessions. A copied session shares one retain; it never owns the node.
namespace verylink {
class error : public std::runtime_error {
public:
    const vlink_result code;
    explicit error(vlink_result result) : std::runtime_error(vlink_error_string(result)), code(result) {}
};

namespace detail {
inline void check(vlink_result r) { if (r != VLINK_OK) throw error(r); }
struct owner {
    vlink_node *ptr = nullptr;
    ~owner() { if (ptr) vlink_node_close(ptr); }
};
struct pin {
    std::weak_ptr<owner> parent;
    vlink_session *ptr;
    pin(const std::shared_ptr<owner>& n, vlink_session *s) : parent(n), ptr(s) {
        if (vlink_session_retain(ptr)) throw error(VLINK_E_WOULD_BLOCK);
    }
    pin(const pin&) = delete;
    pin& operator=(const pin&) = delete;
    ~pin() { if (!parent.expired()) vlink_session_release(ptr); }
};
} // namespace detail

struct message {
    uint8_t type;
    std::vector<uint8_t> bytes;
};

class session {
    friend class node;
    std::shared_ptr<detail::pin> pin_;
    session(const std::shared_ptr<detail::owner>& parent, vlink_session *ptr)
        : pin_(std::make_shared<detail::pin>(parent, ptr)) {}
    vlink_session *get() const {
        if (!pin_ || pin_->parent.expired()) throw error(VLINK_E_CLOSED);
        return pin_->ptr;
    }
public:
    session() = default;
    bool same(const session& other) const {
        return pin_ && other.pin_ && !pin_->parent.expired() &&
               pin_->parent.lock() == other.pin_->parent.lock() && pin_->ptr == other.pin_->ptr;
    }
    void close() const { vlink_session_close(get()); }
    vlink_peer peer() const {
        vlink_peer p;
        detail::check(vlink_session_peer(get(), &p));
        return p;
    }
    // false means temporary backpressure. Empty payloads are real messages.
    bool send(uint8_t type, const std::vector<uint8_t>& bytes) const {
        if (type == VLINK_MSG_PROBE || (type >= VLINK_MSG_CHAN_OPEN && type <= VLINK_MSG_CHAN_RESULT))
            throw error(VLINK_E_INVALID_ARGUMENT);
        auto r = vlink_session_send_message_ex(get(), type, bytes.data(), bytes.size());
        if (r == VLINK_E_WOULD_BLOCK) return false;
        detail::check(r);
        return true;
    }
    bool receive(message& out) const {
        size_t len = 0;
        uint8_t type = 0;
        auto r = vlink_session_recv_message_ex(get(), &type, nullptr, 0, &len);
        if (r == VLINK_E_WOULD_BLOCK) return false;
        if (r == VLINK_E_BUFFER_TOO_SMALL) {
            out.bytes.resize(len);
            r = vlink_session_recv_message_ex(get(), &type, out.bytes.data(), len, &len);
        } else if (!r) out.bytes.clear();
        detail::check(r);
        out.type = type;
        return true;
    }
};

struct event {
    vlink_event_type type;
    session link;
    vlink_result result;
    std::string reason;
    uint32_t path_id;
    bool incoming;
};

class node {
    std::shared_ptr<detail::owner> owner_;
    std::vector<event> events_;
    std::exception_ptr pending_;
    static void accept(void *, vlink_session *s) noexcept { vlink_session_enable_messages(s); }
    static void collect(void *ctx, const vlink_event *ev) noexcept {
        node& n = *static_cast<node *>(ctx);
        try {
            n.events_.push_back({ev->type, session(n.owner_, ev->session), ev->result,
                                 ev->reason ? ev->reason : "", ev->path_id, ev->incoming != 0});
        } catch (...) {
            n.pending_ = std::current_exception();
        }
    }
    vlink_node *get() const {
        if (!owner_) throw error(VLINK_E_CLOSED);
        return owner_->ptr;
    }
public:
    explicit node(const vlink_options& opts, bool incoming = false)
        : owner_(std::make_shared<detail::owner>()) {
        detail::check(vlink_open(&opts, &owner_->ptr));
        if (incoming) vlink_node_set_accept(get(), accept, nullptr);
        vlink_node_set_event_handler(get(), collect, this);
    }
    node(const node&) = delete;
    node& operator=(const node&) = delete;
    ~node() { close(); }
    void close() noexcept {
        if (!owner_) return;
        vlink_node_set_event_handler(owner_->ptr, nullptr, nullptr);
        events_.clear();
        owner_.reset();
    }
    uint16_t udp_port() const { return vlink_node_udp_port(get()); }
    std::string device_id() const {
        const char *id = vlink_node_public_key(get());
        if (!id) throw error(VLINK_E_UNSUPPORTED);
        return id;
    }
    std::string pairing_text(int seconds = 120) const {
        if (seconds <= 0) throw error(VLINK_E_INVALID_ARGUMENT);
        std::unique_ptr<char, decltype(&vlink_free)> text(vlink_pairing_text(get(), seconds), &vlink_free);
        if (!text) throw error(VLINK_E_IDENTITY);
        return text.get();
    }
    session dial(const vlink_dial_options& opts, const char *device_id = nullptr) {
        vlink_session *s = nullptr;
        detail::check(device_id ? vlink_dial_peer(get(), device_id, &opts, &s) : vlink_dial(get(), &opts, &s));
        try {
            detail::check(vlink_session_enable_messages(s));
            return session(owner_, s);
        } catch (...) {
            vlink_session_close(s);
            throw;
        }
    }
    std::vector<event> poll(int timeout_ms = 0) {
        if (vlink_poll(get(), timeout_ms)) throw error(VLINK_E_IO);
        std::vector<event> result;
        result.swap(events_);
        if (pending_) {
            auto failure = pending_;
            pending_ = nullptr;
            std::rethrow_exception(failure);
        }
        return result;
    }
};
} // namespace verylink
#endif
