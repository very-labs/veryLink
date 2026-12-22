// Test only: real peerlink plaintext frames, not a second peerlink session.
#include <vlink/carrier.h>
#include <vlink/race.h>
#include "wire/audio.hpp"
#include "wire/mic_receiver.hpp"
#include "wire/text.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace peerlink;
using Kind = mic::Event::Kind;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

struct Pair {
    char homes[2][40] = {"/tmp/vlink-phone-XXXXXX", "/tmp/vlink-host-XXXXXX"};
    vlink_node *nodes[2]{};
    vlink_session *sessions[2]{};
    FrameDecoder decoders[2];
    int opened[2]{};

    void pump() {
        for (auto n : nodes) CHECK(!vlink_poll(n, 0));
    }
    template<class F> void until(F ready) {
        for (int i = 0; i < 2000; ++i) {
            pump();
            if (ready()) return;
            usleep(500);
        }
        CHECK(false && "deadline");
    }
    Pair() {
        for (int k = 0; k < 2; ++k) {
            vlink_options o = VLINK_OPTIONS_INIT;
            o.config.identity_home = mkdtemp(homes[k]);
            o.config.bind_addr = "127.0.0.1";
            CHECK(o.config.identity_home && !vlink_open(&o, &nodes[k]));
            vlink_node_set_event_handler(nodes[k], [](void *p, const vlink_event *e) {
                CHECK(e->type != VLINK_EVENT_DISCONNECTED);
                if (e->type == VLINK_EVENT_CONNECTED) ++*static_cast<int *>(p);
            }, &opened[k]);
        }
        vlink_node_set_accept(nodes[1], [](void *p, vlink_session *s) {
            auto &rx = *static_cast<vlink_session **>(p);
            CHECK(!rx);
            rx = s;
        }, &sessions[1]);
        char *text = vlink_pairing_text(nodes[1], 60);
        vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
        d.transport = VLINK_TRANSPORT_UDP;
        d.host = "127.0.0.1";
        d.udp_port = vlink_node_udp_port(nodes[1]);
        d.pairing_text = text;
        CHECK(text && !vlink_dial(nodes[0], &d, &sessions[0]));
        vlink_free(text);
        until([&]{ return opened[0] && opened[1] && sessions[1] && vlink_session_paired(sessions[1]); });
    }
    ~Pair() {
        for (int k = 0; k < 2; ++k) {
            CHECK(opened[k] == 1 && !decoders[k].MidFrame());
            vlink_node_set_event_handler(nodes[k], nullptr, nullptr);
            vlink_node_close(nodes[k]);
            for (auto file : {"identity", "peers"}) {
                std::string path = std::string(homes[k]) + "/" + file;
                CHECK(!unlink(path.c_str()));
            }
            CHECK(!rmdir(homes[k]));
        }
    }
    void switch_path(bool add) {
        if (add) {
            int fd[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
            for (int k = 0; k < 2; ++k) {
                CHECK(!fcntl(fd[k], F_SETFL, O_NONBLOCK));
                CHECK(!vlink_carrier_attach_fd(sessions[k], fd[k]));
                close(fd[k]);
            }
            until([&]{ return vlink_session_path_validated(sessions[0], 1) && vlink_session_path_validated(sessions[1], 1); });
            for (auto s : sessions) CHECK(!vlink_session_prefer_tcp(s, 1));
        } else {
            vlink_session_drop_tcp(sessions[1]);
            until([&]{ return !vlink_session_path_validated(sessions[0], 1); });
        }
    }
    Frame transfer(int from, Frame input, int change = 0) {
        auto bytes = EncodeFrame(input);
        CHECK(bytes && bytes->size() > 5);
        Frame output;
        auto &decoder = decoders[1-from];
        size_t pos = 0;
        for (size_t end : {size_t{5}, bytes->size()}) {
            const int path = (change > 0 && pos != 0) || (change < 0 && pos == 0);
            vlink_path_snapshot tx{}, rx{}, after{};
            CHECK(!vlink_session_path_snapshot(sessions[from], path, &tx) && tx.validated && tx.active);
            CHECK(!vlink_session_path_snapshot(sessions[1-from], path, &rx) && rx.validated);
            CHECK(!vlink_session_send(sessions[from], bytes->data()+pos, end-pos));
            until([&]{
                uint8_t buf[113];
                size_t n = vlink_session_recv(sessions[1-from], buf, sizeof buf);
                CHECK(pos+n <= end);
                decoder.Feed({buf, n});
                pos += n;
                return pos == end;
            });
            CHECK(!vlink_session_path_snapshot(sessions[from], path, &after) && after.sent_packets > tx.sent_packets);
            CHECK(!vlink_session_path_snapshot(sessions[1-from], path, &after) && after.received_packets > rx.received_packets);
            if (end == 5) {
                CHECK(decoder.Next(&output) == FrameDecoder::Status::NeedMore && decoder.MidFrame());
                if (change) switch_path(change > 0);
            }
        }
        CHECK(decoder.Next(&output) == FrameDecoder::Status::Frame && !decoder.MidFrame());
        CHECK(input.type == output.type && input.stream == output.stream && input.payload == output.payload);
        return output;
    }
};

int main(int argc, char **argv) {
    int rounds = argc == 2 ? std::atoi(argv[1]) : 8;
    CHECK(rounds > 0 && rounds <= 10000);
    Pair link;
    mic::Receiver receiver({true, false, true});
    std::array<uint8_t, audio::kPcmFrameBytes> pcm{};
    for (int i = 0; i < rounds; ++i) {
        uint32_t id = 1 + 6*i;
        uint64_t now = 1000 + 5000ULL*i;
        for (size_t j = 0; j < pcm.size(); ++j) pcm[j] = uint8_t(i+j);
        auto frame = [&](uint32_t stream, uint32_t seq, bool release, int change = 0) {
            auto data = release ? std::span<const uint8_t>{} : std::span<const uint8_t>{pcm};
            return link.transfer(0, {FrameType::Audio, stream, audio::Encode(now*1000+seq*20000, seq, audio::kPcm, data)}, change);
        };
        auto receive = [&](const Frame &f, bool authorized) {
            return receiver.OnAudio(f.stream, f.payload, authorized, vlink_session_paired(link.sessions[1]), now);
        };
        auto refused = frame(id, 0, false);
        auto denied = receive(refused, false);
        CHECK(denied.size() == 1 && denied[0].kind == Kind::StreamError && denied[0].code == ErrorCode::NotAllowed);
        auto first = frame(id+2, 0, false, 1);
        auto events = receive(first, true);
        CHECK(events.size() == 2 && events[0].kind == Kind::Opened && events[1].kind == Kind::Audio);
        CHECK(std::ranges::equal(events[1].data, pcm));
        auto gap = frame(id+2, 2, false, -1);
        events = receive(gap, true);
        CHECK(events.size() == 2 && events[0].kind == Kind::Silence && events[0].samples == 320);
        CHECK(events[1].kind == Kind::Audio && std::ranges::equal(events[1].data, pcm));
        auto release = frame(id+2, 3, true);
        events = receive(release, true);
        CHECK(events.size() == 1 && events[0].kind == Kind::Released && !receiver.active());
        auto reply = link.transfer(1, {FrameType::Text, id+2, audio::FinalReceipt("本机回环")});
        auto receipt = audio::TakeReceipt(reply.payload, reply.stream == id+2);
        CHECK(receipt && receipt->kind == audio::kFinal && receipt->body == "本机回环");
        CHECK(!audio::TakeReceipt(reply.payload, false));
        CHECK(text::Judge(reply.stream, reply.payload.data(), reply.payload.size(), true, true, true) == text::Verdict::Ignore);
        auto active = frame(id+4, 0, false);
        CHECK(receive(active, true).size() == 2);
        auto cancel = link.transfer(0, {FrameType::Cancel, id+4, {}});
        events.clear();
        CHECK(receiver.OnCancel(cancel.stream, &events) && events.size() == 1 && events[0].kind == Kind::Cancelled);
        CHECK(receive(active, true).empty() && !receiver.active() && !receiver.closed());
    }
    std::printf("LiveTrans: %d encrypted mic rounds, one session, real frame decoder and receiver\n", rounds);
}
