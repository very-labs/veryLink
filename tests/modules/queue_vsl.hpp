#pragma once
// Optional verySL SDK experiment. Fixed synthetic schema matching queue_view.mjs.
#include <vsl/live/live_patch.hpp>
#include <vsl/model/hash.hpp>
#include <vsl/text/parser.hpp>
#include <vsl/wire/vslb.hpp>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

static void check(bool ok) { if (!ok) throw std::runtime_error("queue patch mismatch"); }

static vsl::Model view(int seq, int progress, int count, bool common_time) {
    std::string s = "package /queue\nEpoch = \"hub-A\"\nSequence = " + std::to_string(seq)
        + "\nCoverage {}\nDiscovery { count = " + std::to_string(count) + " }\n";
    if (common_time) s += "Observed = \"" + std::to_string(seq) + "\"\n";
    for (int i = 0; i < count; ++i) {
        s += "i" + std::to_string(i) + " : Row { state = \"available\", progress = "
            + std::to_string(i ? 0 : progress) + ", summary = \"";
        for (int j = 0; j < 32; ++j) s += "测试";
        s += "\"";
        if (!common_time) s += ", observed_at = \"" + std::to_string(seq) + "\"";
        s += " }\n";
    }
    auto parsed = vsl::text::parse_text(s);
    check(!parsed.diags.has_errors());
    return std::move(parsed.model);
}

static std::vector<vsl::u8> pack(const vsl::live::LivePatchFrame& f) {
    std::vector<vsl::u8> packet;
    for (auto n : {f.seq, f.base_hash, f.target_hash})
        for (int i = 0; i < 8; ++i) packet.push_back(static_cast<vsl::u8>(n >> (8*i)));
    packet.push_back(f.is_value_only);
    packet.insert(packet.end(), f.wire_bytes.begin(), f.wire_bytes.end());
    return packet;
}

static vsl::live::LivePatchFrame unpack(const std::vector<vsl::u8>& packet) {
    check(packet.size() > 25 && packet[24] <= 1);
    auto read = [&](size_t pos) {
        vsl::u64 n = 0;
        for (int i = 0; i < 8; ++i) n |= vsl::u64(packet.at(pos+i)) << (8*i);
        return n;
    };
    vsl::live::LivePatchFrame f;
    f.seq = read(0); f.base_hash = read(8); f.target_hash = read(16);
    f.is_value_only = packet[24];
    f.wire_bytes.assign(packet.begin()+25, packet.end());
    return f;
}
