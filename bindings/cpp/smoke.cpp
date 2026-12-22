#include "verylink.hpp"
#include <cstdlib>
#include <iostream>
#include <unistd.h>

namespace {
struct home {
    char path[64] = "/tmp/vlink-cpp-XXXXXX";
    home() { if (!mkdtemp(path)) throw std::runtime_error("mkdtemp"); }
    ~home() {
        unlink((std::string(path) + "/identity").c_str());
        unlink((std::string(path) + "/peers").c_str());
        rmdir(path);
    }
};
void require(bool ok) { if (!ok) throw std::runtime_error("loopback assertion"); }
}

int main() try {
    home a, b;
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.bind_addr = "127.0.0.1";
    opts.config.identity_home = a.path;
    verylink::node server(opts, true);
    opts.config.identity_home = b.path;
    verylink::session stale;
    {
        verylink::node client(opts);
        const auto id = server.device_id();
        auto text = server.pairing_text();
        for (int round = 0; round < 2; round++) {
            vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
            d.host = opts.config.bind_addr;
            d.udp_port = server.udp_port();
            if (!round) d.pairing_text = text.c_str();
            auto caller = client.dial(d, round ? id.c_str() : nullptr);
            stale = caller;
            require(!caller.send(VLINK_MSG_TEXT, {}));
            verylink::session remote;
            bool connected = false, accepted = false;
            for (int i = 0; i < 1500 && (!connected || !accepted); i++) {
                for (const auto& e : server.poll(1)) if (e.type == VLINK_EVENT_CONNECTED) {
                    require(e.incoming);
                    remote = e.link;
                    accepted = true;
                }
                for (const auto& e : client.poll(1)) if (e.type == VLINK_EVENT_CONNECTED) {
                    require(e.link.same(caller) && !e.incoming);
                    connected = true;
                }
            }
            require(connected && accepted);
            char key[65];
            auto peer = caller.peer();
            require(!vlink_peer_device_id(&peer, key) && key == id);
            const std::vector<uint8_t> payload(65535, 0x5a);
            require(caller.send(VLINK_MSG_TEXT, {}) && stale.send(VLINK_MSG_INPUT, payload));
            int seen = 0;
            for (int i = 0; i < 1500 && seen < 2; i++) {
                client.poll(1);
                for (const auto& e : server.poll(1)) if (e.type == VLINK_EVENT_MESSAGE) {
                    verylink::message msg;
                    while (e.link.receive(msg)) {
                        if (!seen) require(msg.type == VLINK_MSG_TEXT && msg.bytes.empty());
                        else require(msg.type == VLINK_MSG_INPUT && msg.bytes == payload);
                        seen++;
                    }
                }
            }
            require(seen == 2);
            remote.close();
            caller.close();
            auto events = client.poll();
            server.poll();
            client.poll();
            require(events.size() == 1 && events[0].type == VLINK_EVENT_DISCONNECTED &&
                    events[0].link.same(stale) && !events[0].reason.empty());
        }
    }
    try { stale.close(); return 2; }
    catch (const verylink::error& e) { require(e.code == VLINK_E_CLOSED); }
    std::cout << "C++11: pairing, reconnect, retained events, empty/max frames, teardown passed\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
