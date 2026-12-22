#pragma once
/* Modern C++17 desktop parity facade over VeryPassBridge (`vp_forwarder` + `vp_admin_command`).
 * Provides RAII LocalForwarder, concurrent `start_best()` racing with single-layer relay head-start,
 * structured diagnostic attempts, and `(relay_id, name)` relay deduplication across macOS/Windows/Linux. */

#include "VeryPassBridge.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace vlink {

struct RelayEndpoint {
    std::string name;
    std::string host;
    uint16_t port = 0;
    std::string relay_id;
    std::string entry_route;
};

struct DialCandidate {
    bool is_relay = false;
    std::string label;
    std::string host;
    uint16_t port = 0;
    std::string relay_id;
    std::string entry_route;

    static DialCandidate relay(std::string label, std::string host, uint16_t port,
                               std::string relay_id, std::string entry_route) {
        DialCandidate c;
        c.is_relay = true;
        c.label = std::move(label);
        c.host = std::move(host);
        c.port = port;
        c.relay_id = std::move(relay_id);
        c.entry_route = std::move(entry_route);
        return c;
    }

    static DialCandidate direct(std::string label, std::string host, uint16_t port) {
        DialCandidate c;
        c.is_relay = false;
        c.label = std::move(label);
        c.host = std::move(host);
        c.port = port;
        return c;
    }
};

struct DialAttempt {
    std::string label;
    int elapsed_ms = 0;
    bool succeeded = false;
    std::string error;
};

inline std::string ascii_lower(std::string s) {
    for (char &ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return s;
}

inline bool is_hex64(const std::string &s) {
    if (s.size() != 64) return false;
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c) != 0; });
}

/* Merge updated relay endpoints deduplicating/replacing by (relay_id, name). */
inline std::vector<RelayEndpoint> merging_relays(const std::vector<RelayEndpoint> &existing,
                                                 const std::vector<RelayEndpoint> &incoming) {
    std::vector<RelayEndpoint> out = existing;
    for (const auto &item : incoming) {
        if (item.host.empty() || item.port == 0 || !is_hex64(item.relay_id) || item.entry_route.empty())
            continue;
        std::string kid = ascii_lower(item.relay_id);
        std::string kname = ascii_lower(item.name);
        auto it = std::find_if(out.begin(), out.end(), [&](const RelayEndpoint &e) {
            return ascii_lower(e.relay_id) == kid && ascii_lower(e.name) == kname;
        });
        if (it != out.end()) *it = item;
        else out.push_back(item);
    }
    return out;
}

class LocalForwarder {
public:
    LocalForwarder() = default;
    ~LocalForwarder() { stop(); }
    LocalForwarder(const LocalForwarder &) = delete;
    LocalForwarder &operator=(const LocalForwarder &) = delete;
    LocalForwarder(LocalForwarder &&o) noexcept : fwd_(o.fwd_) { o.fwd_ = nullptr; }
    LocalForwarder &operator=(LocalForwarder &&o) noexcept {
        if (this != &o) { stop(); fwd_ = o.fwd_; o.fwd_ = nullptr; }
        return *this;
    }

    uint16_t start(const std::string &home, const std::string &host, uint16_t port,
                   const std::string &gateway_id, const std::string &service = "home/app/service",
                   uint16_t local_port = 0, int max_streams = 0, int bulk_max_streams = 6) {
        stop();
        uint16_t bound = 0;
        vp_forwarder *f = nullptr;
        int rc = vp_forwarder_start(home.c_str(), host.c_str(), port, gateway_id.c_str(),
                                    service.c_str(), local_port, &f, &bound);
        if (rc != VP_OK || !f) throw std::runtime_error("vp_forwarder_start failed");
        if (max_streams > 0) vp_forwarder_set_max_streams(f, max_streams);
        if (bulk_max_streams > 0) vp_forwarder_set_bulk_max_streams(f, bulk_max_streams);
        fwd_ = f;
        return bound;
    }

    uint16_t start_via_relay(const std::string &home, const std::string &relay_host, uint16_t relay_port,
                             const std::string &relay_id, const std::string &gateway_id,
                             const std::string &entry_route, const std::string &service = "home/app/service",
                             uint16_t local_port = 0, int max_streams = 0, int bulk_max_streams = 6) {
        stop();
        uint16_t bound = 0;
        vp_forwarder *f = nullptr;
        int rc = vp_forwarder_start_via_relay(home.c_str(), relay_host.c_str(), relay_port,
                                              relay_id.c_str(), gateway_id.c_str(), entry_route.c_str(),
                                              service.c_str(), local_port, &f, &bound);
        if (rc != VP_OK || !f) throw std::runtime_error("vp_forwarder_start_via_relay failed");
        if (max_streams > 0) vp_forwarder_set_max_streams(f, max_streams);
        if (bulk_max_streams > 0) vp_forwarder_set_bulk_max_streams(f, bulk_max_streams);
        fwd_ = f;
        return bound;
    }

    uint16_t bound_port() const { return fwd_ ? vp_forwarder_port(fwd_) : 0; }
    uint16_t bulk_port() const { return fwd_ ? vp_forwarder_bulk_port(fwd_) : 0; }
    void notify_network_change(bool force_reconnect) {
        if (fwd_) vp_forwarder_notify_network_change(fwd_, force_reconnect ? 1 : 0);
    }
    void stop() {
        if (fwd_) { vp_forwarder_stop(fwd_); fwd_ = nullptr; }
    }

    struct RaceWinner {
        std::unique_ptr<LocalForwarder> forwarder;
        DialCandidate candidate;
        uint16_t bound_port = 0;
        uint16_t bulk_port = 0;
        int elapsed_ms = 0;
    };

    /* Concurrent racer across relay & direct candidates with optional relay head-start.
     * Returns IMMEDIATELY once the first healthy candidate wins (slow losers clean up in background). */
    static RaceWinner start_best(
        const std::string &home,
        const std::string &gateway_id,
        const std::vector<DialCandidate> &candidates,
        const std::string &service = "home/app/service",
        int max_streams = 0,
        int bulk_max_streams = 6,
        int relay_head_start_ms = 400,
        std::function<bool(uint16_t)> health_check = nullptr,
        std::function<void(const DialAttempt &)> on_attempt = nullptr
    ) {
        if (candidates.empty()) throw std::invalid_argument("no dial candidates");
        bool has_relay = std::any_of(candidates.begin(), candidates.end(),
                                     [](const DialCandidate &c) { return c.is_relay; });

        struct Shared {
            std::atomic<bool> won{false};
            std::mutex mu;
            std::condition_variable cv;
            size_t remaining = 0;
            RaceWinner winner;
            std::string home, gateway_id, service;
            int max_streams = 0, bulk_max_streams = 6, relay_head_start_ms = 400;
            bool has_relay = false;
            std::function<bool(uint16_t)> health_check;
            std::function<void(const DialAttempt &)> on_attempt;
        };
        auto st = std::make_shared<Shared>();
        st->remaining = candidates.size();
        st->home = home; st->gateway_id = gateway_id; st->service = service;
        st->max_streams = max_streams; st->bulk_max_streams = bulk_max_streams;
        st->relay_head_start_ms = relay_head_start_ms; st->has_relay = has_relay;
        st->health_check = std::move(health_check);
        st->on_attempt = std::move(on_attempt);

        for (const auto &cand : candidates) {
            std::thread([st, cand]() {
                if (st->has_relay && !cand.is_relay && st->relay_head_start_ms > 0) {
                    int slept = 0;
                    while (slept < st->relay_head_start_ms && !st->won.load()) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        slept += 20;
                    }
                    if (st->won.load()) {
                        std::lock_guard<std::mutex> lk(st->mu);
                        if (--st->remaining == 0) st->cv.notify_one();
                        return;
                    }
                }
                auto t0 = std::chrono::steady_clock::now();
                auto f = std::make_unique<LocalForwarder>();
                try {
                    uint16_t bp = cand.is_relay
                        ? f->start_via_relay(st->home, cand.host, cand.port, cand.relay_id, st->gateway_id,
                                             cand.entry_route, st->service, 0, st->max_streams, st->bulk_max_streams)
                        : f->start(st->home, cand.host, cand.port, st->gateway_id, st->service,
                                   0, st->max_streams, st->bulk_max_streams);
                    if (st->won.load()) {
                        f->stop();
                    } else {
                        bool ok = st->health_check ? st->health_check(bp) : true;
                        int ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0).count());
                        std::lock_guard<std::mutex> lk(st->mu);
                        if (ok && !st->won.exchange(true)) {
                            st->winner.bound_port = bp;
                            st->winner.bulk_port = f->bulk_port();
                            st->winner.candidate = cand;
                            st->winner.elapsed_ms = ms;
                            st->winner.forwarder = std::move(f);
                            if (st->on_attempt) st->on_attempt(DialAttempt{cand.label, ms, true, ""});
                            st->cv.notify_one();
                        } else {
                            f->stop();
                            if (st->on_attempt) st->on_attempt(DialAttempt{cand.label, ms, false, ok ? "lost race" : "health failed"});
                        }
                    }
                } catch (const std::exception &ex) {
                    f->stop();
                    int ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count());
                    std::lock_guard<std::mutex> lk(st->mu);
                    if (st->on_attempt) st->on_attempt(DialAttempt{cand.label, ms, false, ex.what()});
                }
                std::lock_guard<std::mutex> lk(st->mu);
                if (--st->remaining == 0) st->cv.notify_one();
            }).detach();
        }

        std::unique_lock<std::mutex> lk(st->mu);
        st->cv.wait(lk, [&]() { return st->won.load() || st->remaining == 0; });
        if (!st->winner.forwarder) throw std::runtime_error("all candidates failed");
        return std::move(st->winner);
    }

private:
    vp_forwarder *fwd_ = nullptr;
};

} // namespace vlink
