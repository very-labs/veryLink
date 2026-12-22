#include "queue_vsl.hpp"
#include <vlink/vlink.h>
#include <filesystem>
#include <optional>
#include <random>

using Bytes = std::vector<vsl::u8>;
using Session = vsl::live::LivePatchSession;
namespace fs = std::filesystem;

struct Temporary {
    fs::path path = fs::temp_directory_path() / ("vl-vsl-" + std::to_string(std::random_device{}()));
    Temporary() { check(fs::create_directory(path)); }
    ~Temporary() { fs::remove_all(path); }
};

struct Link {
    vlink_node *a = nullptr, *b = nullptr;
    vlink_session *tx = nullptr, *rx = nullptr;
    vlink_channel *sender = nullptr, *receiver = nullptr;
    uint64_t now = 1000;
    ~Link() {
        if (a) vlink_node_close(a);
        if (b) vlink_node_close(b);
    }
    void poll() {
        ++now;
        check(!vlink_poll(a, 0) && !vlink_poll(b, 0));
        check(vlink_session_get_state(tx) != VLINK_CLOSED);
    }
    void open(const fs::path& dir, bool paired) {
        vlink_options o = VLINK_OPTIONS_INIT;
        o.config.now_ms = [](void *p) { return *static_cast<uint64_t*>(p); };
        o.config.now_ctx = &now;
        o.config.bind_addr = "127.0.0.1";
        const auto left = (dir/"a").string(), right = (dir/"b").string();
        o.config.identity_home = left.c_str(); check(!vlink_open(&o, &a));
        o.config.identity_home = right.c_str(); check(!vlink_open(&o, &b));
        vlink_node_set_accept(b, [](void *ctx, vlink_session *s) { static_cast<Link*>(ctx)->rx = s; }, this);
        vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
        d.host = o.config.bind_addr;
        d.udp_port = vlink_node_udp_port(b);
        d.transport = VLINK_TRANSPORT_UDP;
        if (paired) check(!vlink_dial_peer(a, vlink_node_public_key(b), &d, &tx));
        else {
            char *text = vlink_pairing_text(b, 120);
            check(text);
            d.pairing_text = text;
            const auto err = vlink_dial(a, &d, &tx);
            vlink_free(text);
            check(!err);
        }
        for (int i = 0; i < 5000; ++i) {
            poll();
            if (rx && vlink_session_get_state(tx) == VLINK_OPEN && vlink_session_get_state(rx) == VLINK_OPEN &&
                (paired || (vlink_session_paired(tx) && vlink_session_paired(rx)))) {
                check(!vlink_channel_open(tx, VLINK_CHANNEL_CONTROL, &sender));
                check(!vlink_channel_open(rx, VLINK_CHANNEL_CONTROL, &receiver));
                return;
            }
        }
        throw std::runtime_error("pairing deadline");
    }
    Bytes cross(const Bytes& data, bool reverse = false) {
        auto src = reverse ? receiver : sender, dst = reverse ? sender : receiver;
        check(!vlink_channel_send(src, data.data(), data.size()));
        Bytes result(VLINK_MESSAGE_MAX);
        size_t n = 0;
        for (int i = 0; i < 5000; ++i) {
            poll();
            auto status = vlink_channel_recv(dst, result.data(), result.size(), &n);
            if (status == VLINK_OK) break;
            check(status == VLINK_E_WOULD_BLOCK);
        }
        result.resize(n);
        check(n == data.size() && result == data);
        return result;
    }
};

// One authenticated subscription, fixed schema and view epoch. A receipt refers to
// application state, not a connection-local patch number or transport ACK.
struct Revision {
    vsl::u64 seq;
    vsl::Model model;
    Bytes receipt() const {
        Bytes bytes;
        for (auto n : {seq, vsl::hash_model(model)})
            for (int i = 0; i < 8; ++i) bytes.push_back(static_cast<vsl::u8>(n >> (8*i)));
        return bytes;
    }
};
struct Owner {
    Revision base;
    std::optional<Revision> pending;
    bool resume(const Bytes& receipt) {
        if (pending && pending->receipt() == receipt) base = std::move(*pending);
        else if (base.receipt() != receipt) return false;
        pending.reset();
        return true;
    }
    Bytes prepare(Revision target) {
        check(!pending && target.seq > base.seq);
        Session builder(base.model);
        auto patch = builder.diff_and_commit(target.model);
        patch.seq = target.seq;
        pending = std::move(target);
        return pack(patch);
    }
};

static bool apply_patch(Revision& current, const Bytes& data) {
    auto f = unpack(data);
    if (f.seq <= current.seq) return false;
    Session staged(current.model);
    std::string error;
    if (!staged.apply_frame(f, error)) return false;
    current = {f.seq, staged.current()};
    return true;
}

int main() {
    Temporary dir;
    Owner owner{{1, view(1, 0, 32, true)}, std::nullopt};
    auto initial = vsl::wire::encode(owner.base.model);
    Revision client{};
    Bytes old;
    {
        Link link; link.open(dir.path, false);
        client = {1, vsl::wire::decode(link.cross(initial))};
        check(owner.resume(link.cross(client.receipt(), true)));
        old = owner.prepare({3, view(3, 1, 32, true)});
        check(apply_patch(client, link.cross(old)));
        // Client applied the update. Disconnect before it sends a receipt.
    }
    {
        Link link; link.open(dir.path, true);
        auto wrong = client.receipt();
        wrong[0] ^= 1;
        check(!owner.resume(link.cross(wrong, true)) && owner.pending && owner.base.seq == 1);
        check(owner.base.seq == 1 && owner.resume(link.cross(client.receipt(), true)) && owner.base.seq == 3);
        check(!apply_patch(client, link.cross(old)));
        auto patch = owner.prepare({4, view(4, 2, 33, true)});
        check(!unpack(patch).is_value_only);
        link.cross(patch); // received but not committed
    }
    {
        Link link; link.open(dir.path, true);
        check(owner.resume(link.cross(client.receipt(), true)) && owner.base.seq == 3);
        auto latest = owner.prepare({103, view(103, 100, 33, true)});
        check(apply_patch(client, link.cross(latest)));
        check(owner.resume(link.cross(client.receipt(), true)) && owner.base.seq == 103);
        check(!owner.pending && client.receipt() == owner.base.receipt());
        std::cout << "snapshot=" << initial.size() << " value=" << old.size() << " structural=" << latest.size()
                  << " receipt=" << client.receipt().size() << " resumes=pending,confirmed" << std::endl;
    }
    {
        Link link; link.open(dir.path, true);
        client.model = view(103, 99, 33, true); // same revision, different local content
        check(!owner.resume(link.cross(client.receipt(), true)));
        client.model = vsl::wire::decode(link.cross(vsl::wire::encode(owner.base.model)));
        check(owner.resume(link.cross(client.receipt(), true)));
    }
}
