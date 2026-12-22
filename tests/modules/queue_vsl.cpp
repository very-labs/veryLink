#include "queue_vsl.hpp"

int main() {
    for (bool common : {false, true}) {
        auto initial = view(1, 0, 32, common);
        auto snapshot = vsl::wire::encode(initial);
        vsl::live::LivePatchSession tx(initial), rx(vsl::wire::decode(snapshot));
        std::cout << (common ? "shared time" : "per-row time") << " snapshot=" << snapshot.size();
        auto test = [&](const char* label, const vsl::Model& next, bool value) {
            auto f = tx.diff_and_commit(next);
            check(!f.wire_bytes.empty() && f.is_value_only == value);
            auto packet = pack(f);
            std::cout << ' ' << label << '=' << packet.size() << (f.is_value_only ? "(value)" : "(struct)");
            auto incoming = unpack(packet);
            std::string error;
            const auto before = rx.current_hash();
            check(incoming.seq == rx.sequence()+1);
            incoming.target_hash ^= 1;
            check(!rx.apply_frame(incoming, error) && rx.current_hash() == before);
            incoming.target_hash ^= 1;
            check(rx.apply_frame(incoming, error) && rx.current_hash() == vsl::hash_model(next));
            check(!rx.apply_frame(incoming, error) && rx.current_hash() == tx.current_hash());
        };
        test("progress", view(3, 1, 32, common), true);
        test("append", view(4, 1, 33, common), false);
        test("remove", view(5, 1, 32, common), false);
        std::cout << std::endl;
    }
}
