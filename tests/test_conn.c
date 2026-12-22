#include <stdlib.h>
#include <string.h>

#include "core/conn.h"
#include "test.h"
#include "util/rng.h"
#include "wire/frame.h"
#include "wire/packet.h"

void test_conn(void);

#define MAX_Q 4096

typedef struct item {
    uint64_t due;
    uint8_t *data;
    size_t len;
} item;

typedef struct link {
    item q[MAX_Q];
    int n;
    uint32_t delay_ms;
    uint32_t jitter_ms;
    int loss_pct;
    vlink_test_rng rng;
    vlink_conn *to;
} link;

static void link_send(void *ctx, const uint8_t *pkt, size_t len) {
    link *l = (link *)ctx;
    item *it;

    if (l->loss_pct > 0 && (int)(vlink_test_rng_next(&l->rng) % 100u) < l->loss_pct) return;
    if (l->n >= MAX_Q) return;

    it = &l->q[l->n];
    it->data = (uint8_t *)malloc(len);
    if (!it->data) return;
    memcpy(it->data, pkt, len);
    it->len = len;
    it->due = (uint64_t)(vlink_test_rng_next(&l->rng) % (l->jitter_ms + 1u)) + l->delay_ms;
    l->n++;
}

static void link_advance(link *l, uint64_t now) {
    int i = 0;
    while (i < l->n) {
        if (l->q[i].due <= now) {
            (void)vlink_conn_input(l->to, now, l->q[i].data, l->q[i].len);
            free(l->q[i].data);
            l->q[i] = l->q[--l->n];
        } else {
            i++;
        }
    }
}

/* The due timestamps above are relative; make them absolute on send. */
typedef struct dir {
    link l;
    uint64_t base;
} dir;

static void dir_flush(dir *d, vlink_conn *c, uint64_t now) {
    d->l.delay_ms += (uint32_t)now;
    (void)vlink_conn_flush(c, now, link_send, &d->l);
    d->l.delay_ms -= (uint32_t)now;
}

static void dir_tick(dir *d, vlink_conn *c, uint64_t now) {
    d->l.delay_ms += (uint32_t)now;
    (void)vlink_conn_tick(c, now, link_send, &d->l);
    d->l.delay_ms -= (uint32_t)now;
}

static int run_transfer(int loss_pct, uint32_t jitter_ms, size_t total, uint64_t *out_steps,
                        vlink_stats *out_stats) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    dir ab, ba;
    uint8_t *pattern = NULL;
    uint8_t *received = NULL;
    size_t got = 0;
    uint64_t t;
    int ok = 0;

    memset(&ab, 0, sizeof ab);
    memset(&ba, 0, sizeof ba);
    ab.l.to = b;
    ba.l.to = a;
    ab.l.delay_ms = 10;
    ba.l.delay_ms = 10;
    ab.l.jitter_ms = jitter_ms;
    ba.l.jitter_ms = jitter_ms;
    ab.l.loss_pct = loss_pct;
    ba.l.loss_pct = loss_pct;
    vlink_test_rng_seed(&ab.l.rng, 1234);
    vlink_test_rng_seed(&ba.l.rng, 5678);

    pattern = (uint8_t *)malloc(total);
    received = (uint8_t *)malloc(total);
    if (!pattern || !received) goto done;
    {
        size_t i;
        for (i = 0; i < total; i++) pattern[i] = (uint8_t)(i * 31u + 7u);
    }

    /* The application hands the whole payload over at once. */
    CHECK(vlink_conn_queue(a, pattern, total) == NULL);

    for (t = 0; t < 120000; t++) {
        uint64_t now = t;
        size_t n;

        link_advance(&ab.l, now);
        link_advance(&ba.l, now);
        dir_flush(&ab, a, now);
        dir_flush(&ba, b, now);
        dir_tick(&ab, a, now);
        dir_tick(&ba, b, now);

        n = vlink_conn_read(b, received + got, total - got);
        got += n;
        if (got == total) break;
        if (vlink_conn_state(a) == VLINK_CONN_CLOSED) break;
    }

    ok = got == total && memcmp(pattern, received, total) == 0;
    if (!ok) {
        {
            vlink_stats sa, sb;
            vlink_conn_get_stats(a, &sa);
            vlink_conn_get_stats(b, &sb);
            fprintf(stderr,
                    "  transfer: got %zu/%zu, a=%d(%s) cwnd=%llu srtt=%llu rto=%llu retx=%llu "
                    "sent=%llu; b=%d(%s) recv=%llu\n",
                    got, total, vlink_conn_state(a), vlink_conn_close_reason(a),
                    (unsigned long long)sa.cwnd, (unsigned long long)sa.srtt_ms,
                    (unsigned long long)sa.rto_ms, (unsigned long long)sa.retransmits,
                    (unsigned long long)sa.packets_sent, vlink_conn_state(b),
                    vlink_conn_close_reason(b), (unsigned long long)sb.packets_received);
        }
    }
    if (out_steps) *out_steps = t;
    if (out_stats) vlink_conn_get_stats(a, out_stats);

done:
    free(pattern);
    free(received);
    vlink_conn_free(a);
    vlink_conn_free(b);
    return ok;
}

static void test_clean(void) {
    uint64_t steps = 0;
    vlink_stats st;
    CHECK(run_transfer(0, 0, 200000, &steps, &st));
    CHECK_EQ_U64(st.retransmits, 0);
    CHECK(st.cwnd >= 1200);
    CHECK(st.srtt_ms > 0);
    /* 10 ms each way: 200 KB cannot finish in under 20 ms. */
    CHECK(steps > 20);
}

static void test_lossy(void) {
    uint64_t steps = 0;
    vlink_stats st;
    CHECK(run_transfer(10, 2, 200000, &steps, &st));
    CHECK(st.retransmits > 0);
}

static void test_flow_control(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    uint8_t chunk[4096];
    size_t queued = 0;
    int i;

    memset(chunk, 0xab, sizeof chunk);
    for (i = 0; i < (int)(VLINK_INITIAL_MAX_DATA / sizeof chunk) + 16; i++) {
        const char *err = vlink_conn_queue(a, chunk, sizeof chunk);
        if (err) {
            CHECK(strcmp(err, "busy") == 0);
            break;
        }
        queued += sizeof chunk;
    }
    CHECK(queued <= VLINK_INITIAL_MAX_DATA);
    CHECK(queued > VLINK_INITIAL_MAX_DATA - sizeof chunk);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_close(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    dir ab;
    uint64_t t;

    memset(&ab, 0, sizeof ab);
    ab.l.to = b;
    ab.l.delay_ms = 1;
    vlink_test_rng_seed(&ab.l.rng, 9);

    for (t = 0; t < 20; t++) {
        link_advance(&ab.l, t);
        dir_flush(&ab, a, t);
        dir_tick(&ab, a, t);
        if (vlink_conn_state(b) == VLINK_CONN_OPEN) break;
    }
    CHECK(vlink_conn_state(b) == VLINK_CONN_OPEN);

    vlink_conn_close(a, 0x01, "bye");
    for (; t < 40; t++) {
        link_advance(&ab.l, t);
        dir_flush(&ab, a, t);
    }
    CHECK(vlink_conn_state(a) == VLINK_CONN_CLOSED);
    CHECK(vlink_conn_state(b) == VLINK_CONN_CLOSED);

    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* First packet lost: the dialler must retransmit the Initial on PTO. */
static void test_hello_loss(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    dir ab, ba;
    uint64_t t;
    int dropped = 0;
    int opened = 0;

    memset(&ab, 0, sizeof ab);
    memset(&ba, 0, sizeof ba);
    ab.l.to = b;
    ba.l.to = a;
    ab.l.delay_ms = 5;
    ba.l.delay_ms = 5;
    vlink_test_rng_seed(&ab.l.rng, 3);
    vlink_test_rng_seed(&ba.l.rng, 4);

    for (t = 0; t < 3000; t++) {
        /* Drop exactly the first datagram (the Initial). */
        while (ab.l.n > 0 && ab.l.q[0].due <= t) {
            if (!dropped) {
                dropped = 1;
                free(ab.l.q[0].data);
                memmove(&ab.l.q[0], &ab.l.q[1], (size_t)(ab.l.n - 1) * sizeof(item));
                ab.l.n--;
                continue;
            }
            break;
        }
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        if (vlink_conn_state(a) == VLINK_CONN_OPEN) {
            opened = 1;
            break;
        }
    }
    CHECK(dropped == 1);
    CHECK(opened == 1);
    if (!opened)
        fprintf(stderr, "  hello: state a=%d %s b=%d %s\n", vlink_conn_state(a),
                vlink_conn_close_reason(a), vlink_conn_state(b), vlink_conn_close_reason(b));
    CHECK(t > 400); /* it took at least one PTO */
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* FIN: the peer reads every byte and then sees EOF. */
static void test_fin(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    dir ab, ba;
    uint8_t *buf = (uint8_t *)malloc(100000);
    uint8_t *out = (uint8_t *)malloc(100000);
    size_t got = 0;
    uint64_t t;

    memset(&ab, 0, sizeof ab);
    memset(&ba, 0, sizeof ba);
    ab.l.to = b;
    ba.l.to = a;
    ab.l.delay_ms = 5;
    ba.l.delay_ms = 5;
    vlink_test_rng_seed(&ab.l.rng, 11);
    vlink_test_rng_seed(&ba.l.rng, 12);
    memset(buf, 0x5a, 100000);

    CHECK(vlink_conn_queue(a, buf, 100000) == NULL);
    /* Queue the FIN before the handshake completes: it must wait for data. */
    CHECK(vlink_conn_finish(a) == NULL);
    CHECK(vlink_conn_finish(a) == NULL); /* idempotent */

    for (t = 0; t < 20000 && !vlink_conn_eof(b); t++) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        dir_tick(&ab, a, t);
        got += vlink_conn_read(b, out + got, 100000 - got);
    }
    CHECK_EQ_U64(got, 100000);
    CHECK(vlink_conn_eof(b) == 1);
    CHECK(memcmp(buf, out, 100000) == 0);

    free(buf);
    free(out);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* After close nothing but the CLOSE frame may be sent, and no timers remain. */
static void test_close_with_data(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    dir ab;
    uint8_t *buf = (uint8_t *)malloc(100000);
    vlink_stats before, after;
    uint64_t t;

    memset(&ab, 0, sizeof ab);
    ab.l.to = b;
    ab.l.delay_ms = 5;
    vlink_test_rng_seed(&ab.l.rng, 21);
    memset(buf, 0x11, 100000);

    CHECK(vlink_conn_queue(a, buf, 100000) == NULL);
    for (t = 0; t < 30; t++) {
        link_advance(&ab.l, t);
        dir_flush(&ab, a, t);
    }
    vlink_conn_get_stats(a, &before);
    vlink_conn_close(a, 0x01, "done");
    for (; t < 200; t++) {
        link_advance(&ab.l, t);
        dir_flush(&ab, a, t);
        dir_tick(&ab, a, t);
    }
    vlink_conn_get_stats(a, &after);

    CHECK(vlink_conn_timeout_ms(a, t) == -1);
    CHECK(vlink_conn_state(b) == VLINK_CONN_CLOSED);
    /* At most the CLOSE frame itself goes out after close. */
    CHECK(after.packets_sent <= before.packets_sent + 1);

    free(buf);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static int inject_stream(vlink_conn *c, uint32_t pn, uint32_t sid, uint64_t off,
                         const void *data, size_t n, int fin) {
    vbuf frame, pkt;
    vbuf_init(&frame);
    vbuf_init(&pkt);
    CHECK(!vframe_stream(&frame, sid, off, fin ? VLINK_STREAM_FIN : 0, data, n));
    CHECK(!vpacket_write_short(&pkt, 2, pn, 0, 0, 0, frame.p, frame.len, 0));
    int rc = vlink_conn_input(c, pn, pkt.p, pkt.len);
    vbuf_free(&pkt);
    vbuf_free(&frame);
    return rc;
}

static void test_mux_gap(void) {
    vlink_conn *c = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    vl_mux *a = vl_mux_open(c, 16), *b = vl_mux_open(c, 18);
    uint8_t out[16];
    CHECK(a && b && !vl_mux_open(c, 16));
    CHECK(!inject_stream(c, 1, 16, 3, "def", 3, 1));
    CHECK(!inject_stream(c, 2, 18, 0, "other", 5, 1));
    CHECK(!inject_stream(c, 3, VLINK_CONTROL_STREAM, 0, "ctrl", 4, 0));
    CHECK(!vl_mux_eof(a) && !vl_mux_read(a, out, sizeof out));
    CHECK(vl_mux_eof(b) && vl_mux_read(b, out, sizeof out) == 5 && !memcmp(out, "other", 5));
    CHECK(vlink_conn_read(c, out, sizeof out) == 4 && !memcmp(out, "ctrl", 4));
    CHECK(!inject_stream(c, 4, 16, 1, "bcde", 4, 0));
    CHECK(!inject_stream(c, 5, 16, 0, "ab", 2, 0));
    CHECK(vl_mux_eof(a) && vl_mux_read(a, out, 2) == 2 && !memcmp(out, "ab", 2));
    CHECK(!inject_stream(c, 6, 16, 0, "abcdef", 6, 1));
    CHECK(vl_mux_read(a, out, sizeof out) == 4 && !memcmp(out, "cdef", 4));
    CHECK(vl_mux_consumed(a) == 6);
    vl_mux_release(a);
    CHECK(!vl_mux_open(c, 16));
    a = vl_mux_open(c, 256);
    CHECK(a && !inject_stream(c, 7, 16, 0, "old", 3, 1));
    CHECK(!vl_mux_eof(a) && !vl_mux_read(a, out, sizeof out));
    CHECK(!inject_stream(c, 8, 256, 0, NULL, 0, 1));
    CHECK(vl_mux_eof(a));
    CHECK(inject_stream(c, 9, 256, 0, "x", 1, 0) != 0);
    vlink_conn_free(c);
}

static void test_mux_wrap(void) {
    vlink_conn *c = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    vl_mux *a = vl_mux_open(c, 16);
    uint8_t block[1024], out[1024];
    uint32_t pn = 1;
    unsigned blocks = VL_MUX_WINDOW / sizeof block;
    for (unsigned i = 0; i < blocks; ++i) {
        memset(block, (int)i, sizeof block);
        CHECK(!inject_stream(c, pn++, 16, i * sizeof block, block, sizeof block, 0));
    }
    CHECK(vl_mux_read(a, out, 3) == 3);
    CHECK(!inject_stream(c, pn++, 16, VL_MUX_WINDOW, "xyz", 3, 0));
    for (unsigned i = 0; i < blocks; ++i) {
        size_t want = i ? sizeof block : sizeof block - 3;
        memset(block, (int)i, sizeof block);
        CHECK(vl_mux_read(a, out, want) == want && !memcmp(out, block, want));
    }
    CHECK(vl_mux_read(a, out, sizeof out) == 3 && !memcmp(out, "xyz", 3));
    CHECK(!vl_mux_read(a, out, sizeof out));
    /* Note: reading 64 KiB auto-tuned rx_cap from 64 KiB -> 128 KiB (BDP growth!),
     * so writing +128 KiB (1 byte past new dynamic window) must still be rejected! */
    CHECK(!inject_stream(c, pn++, 16, vl_mux_consumed(a) + VL_MUX_WINDOW, "ok", 2, 0));
    CHECK(vl_mux_read(a, out, sizeof out) == 0); /* gap before VL_MUX_WINDOW */
    CHECK(inject_stream(c, pn, 16, vl_mux_consumed(a) + (VL_MUX_WINDOW * 2u), "!", 1, 0) != 0);
    vlink_conn_free(c);
}

static void test_mux_dynamic_bdp_growth(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    CHECK(a && b);
    dir ab = {0}, ba = {0};
    ab.l.to = b;
    ba.l.to = a;
    ab.l.delay_ms = ba.l.delay_ms = 2;
    vlink_test_rng_seed(&ab.l.rng, 1111);
    vlink_test_rng_seed(&ba.l.rng, 2222);
    /* Complete handshake first */
    uint64_t t = 1;
    for (; t < 100 && (vlink_conn_state(a) != VLINK_CONN_OPEN || vlink_conn_state(b) != VLINK_CONN_OPEN); ++t) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        dir_tick(&ab, a, t);
        dir_tick(&ba, b, t);
    }
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN && vlink_conn_state(b) == VLINK_CONN_OPEN);
    vl_mux *tx = vl_mux_open(a, 16);
    vl_mux *rx = vl_mux_open(b, 16);
    CHECK(tx && rx);

    /* Starts lean at 64 KiB (100% compatible with legacy 64 KiB peers) */
    vlink_stream_stats st = {.struct_size = sizeof st};
    vl_mux_stats(tx, t, &st);
    CHECK(st.write_space == VL_MUX_INITIAL_WINDOW);

    /* Stream 512 KiB in chunks and verify rx auto-tunes window past 64 KiB -> 128 -> 256 -> 512 KiB! */
    static uint8_t chunk[32768];
    static uint8_t recv_buf[32768];
    uint64_t sent_total = 0, read_total = 0;
    uint32_t max_seen_space = st.write_space;
    for (int iter = 0; iter < 4000 && read_total < (512u << 10); ++iter, t += 1) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        vl_mux_stats(tx, t, &st);
        if (st.write_space > max_seen_space) max_seen_space = st.write_space;
        while (sent_total < (512u << 10)) {
            vl_mux_stats(tx, t, &st);
            size_t want = (512u << 10) - sent_total;
            if (want > sizeof chunk) want = sizeof chunk;
            if (want > st.write_space) break;
            for (size_t j = 0; j < want; ++j) chunk[j] = (uint8_t)((sent_total + j) & 0xffu);
            CHECK(!vl_mux_write(tx, chunk, want, t));
            sent_total += want;
        }
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        dir_tick(&ab, a, t);
        dir_tick(&ba, b, t);
        size_t r;
        while ((r = vl_mux_read(rx, recv_buf, sizeof recv_buf)) > 0) {
            for (size_t j = 0; j < r; ++j)
                CHECK(recv_buf[j] == (uint8_t)((read_total + j) & 0xffu));
            read_total += r;
        }
    }
    CHECK(read_total == (512u << 10));
    /* Window must have auto-tuned strictly above the initial 64 KiB (at least 256 KiB)! */
    CHECK(max_seen_space >= (256u << 10));
    while (ab.l.n) free(ab.l.q[--ab.l.n].data);
    while (ba.l.n) free(ba.l.q[--ba.l.n].data);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_acked_control_idle(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    dir ab = {0}, ba = {0};
    ab.l.to = b;
    ba.l.to = a;
    ab.l.delay_ms = ba.l.delay_ms = 10;
    vlink_test_rng_seed(&ab.l.rng, 1234);
    vlink_test_rng_seed(&ba.l.rng, 5678);
    uint8_t byte = 42, received = 0;
    CHECK(!vlink_conn_queue(a, &byte, 1));
    for (uint64_t t = 1; t <= 1000; ++t) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        dir_tick(&ab, a, t);
        dir_tick(&ba, b, t);
    }
    vlink_stats stats;
    vlink_conn_get_stats(a, &stats);
    CHECK(stats.srtt_ms > 0 && !stats.retransmits);
    CHECK(vlink_conn_read(b, &received, 1) == 1 && received == byte);
    CHECK(vlink_conn_timeout_ms(a, 1000) != 0);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_exhausted_control_pto_no_spin(void) {
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, 1200);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, 1200);
    dir ab = {0}, ba = {0};
    ab.l.to = b;
    ba.l.to = a;
    ab.l.delay_ms = ba.l.delay_ms = 10;
    vlink_test_rng_seed(&ab.l.rng, 1234);
    vlink_test_rng_seed(&ba.l.rng, 5678);
    uint8_t byte = 1, received = 0;
    CHECK(!vlink_conn_queue(a, &byte, 1));
    for (uint64_t t = 1; t <= 200; ++t) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        dir_tick(&ab, a, t);
        dir_tick(&ba, b, t);
    }
    CHECK(vlink_conn_read(b, &received, 1) == 1 && received == 1);
    ab.l.loss_pct = 100;
    byte = 2;
    CHECK(!vlink_conn_queue(a, &byte, 1));
    for (uint64_t t = 201; t <= 5000; ++t) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        dir_tick(&ab, a, t);
        dir_tick(&ba, b, t);
    }
    CHECK(vlink_conn_timeout_ms(a, 5000) != 0);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

void test_conn(void) {
    test_acked_control_idle();
    test_exhausted_control_pto_no_spin();
    test_mux_gap();
    test_mux_wrap();
    test_mux_dynamic_bdp_growth();
    test_clean();
    test_lossy();
    test_flow_control();
    test_close();
    test_hello_loss();
    test_fin();
    test_close_with_data();
}
