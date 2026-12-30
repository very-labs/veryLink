/* Internal storage and accounting checks. Public delivery is covered by
 * test_app_contract; no allocator hooks are needed in the shipped library. */
#include "app_session/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static void check(const vlink_app_session *s) {
    const vl_app_frame *last = NULL;
    size_t queued = 0, cached = 0;
    unsigned n = 0, spares = 0;
    for (const vl_app_frame *f = s->tx.first; f; f = f->next) {
        CHECK(++n <= s->opt.max_pending_frames);
        queued += sizeof *f + f->len;
        last = f;
    }
    CHECK(last == s->tx.last && queued == s->status.queued_bytes && n == s->status.queued_frames);
    for (const vl_app_frame *f = s->tx.spare; f; f = f->next) {
        CHECK(++spares <= 4 && f->len <= 256 && f->len == s->tx.spare->len);
        CHECK(f != last);
        cached += sizeof *f + f->len;
    }
    CHECK(spares == s->spare_count && cached <= 320);
    CHECK(n + spares <= s->opt.max_pending_frames && queued + cached <= s->opt.tx_bytes);
}

static void burst(void) {
    vlink_app_session s = {0};
    s.opt.max_pending_frames = 4;
    s.opt.tx_bytes = 4 * (sizeof(vl_app_frame) + 64);
    s.status.max_message = s.opt.tx_bytes - sizeof(vl_app_frame);
    uint8_t data[320] = {0};
    for (int round = 0; round < 256; ++round) {
        for (unsigned i = 0; i < 4; ++i) {
            vl_app_frame *spare = s.tx.spare;
            memset(data, round + (int)i, 64);
            CHECK(!vl_app_enqueue(&s, data, 64));
            if (round) CHECK(spare && s.tx.last == spare);
            check(&s);
        }
        CHECK(vl_app_enqueue(&s, NULL, 0) == VLINK_E_WOULD_BLOCK);
        for (unsigned i = 0; i < 4; ++i) {
            CHECK(s.tx.first->len == 64);
            memset(data, round + (int)i, 64);
            CHECK(!memcmp(s.tx.first + 1, data, 64));
            vl_app_consume(&s);
            check(&s);
        }
        CHECK(s.spare_count == 4);
    }
    CHECK(!vl_app_enqueue(&s, data, 64));
    vl_app_frame *head = s.tx.first, *spare = s.tx.spare;
    CHECK(vl_app_enqueue(&s, NULL, 1) == VLINK_E_INVALID_ARGUMENT);
    CHECK(vl_app_enqueue(&s, data, s.status.max_message) == VLINK_E_WOULD_BLOCK);
    CHECK(s.tx.spare == spare && s.spare_count == 3);
    /* A different length uses every remaining byte. The partially written
     * head must stay put; spare storage cannot reduce usable queue credit. */
    CHECK(!vl_app_enqueue(&s, data, s.status.max_message - sizeof *head - 64));
    CHECK(s.tx.first == head && !s.tx.spare && s.status.queued_bytes == s.opt.tx_bytes);
    CHECK(vl_app_enqueue(&s, NULL, 0) == VLINK_E_WOULD_BLOCK);
    check(&s);
    vl_app_consume(&s);
    CHECK(s.spare_count == 1 && s.status.queued_frames == 1);
    vlink_app_revoke(&s);
    check(&s);
    CHECK(!s.tx.first && !s.tx.spare && s.status.last_result == VLINK_E_REJECTED);
}

static void limits(void) {
    const unsigned sizes[] = {0, 1, 64, 65, 128, 256, 257, 4096};
    uint8_t data[4096] = {0};
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
        vlink_app_session s = {0};
        s.opt.max_pending_frames = 8;
        s.opt.tx_bytes = 65536;
        s.status.max_message = sizeof data;
        for (int j = 0; j < 8; ++j) CHECK(!vl_app_enqueue(&s, data, sizes[i]));
        CHECK(vl_app_enqueue(&s, NULL, 0) == VLINK_E_WOULD_BLOCK);
        while (s.tx.first) { vl_app_consume(&s); check(&s); }
        size_t allowed = sizes[i] > 256 ? 0 : 320 / (sizeof(vl_app_frame) + sizes[i]);
        CHECK(s.spare_count == (allowed > 4 ? 4 : allowed));
        vl_app_finish(&s, VLINK_E_CLOSED, 1);
        CHECK(s.status.state == VLINK_APP_OFFLINE && !s.tx.spare);
        check(&s);
    }
}

int main(void) {
    burst(); limits();
    puts("app queue: bounded reuse, byte and frame limits, stable head and cleanup passed");
    return 0;
}
