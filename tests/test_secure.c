#include <stdlib.h>
#include <string.h>

#include "core/conn.h"
#include "wire/frame.h"
#include "wire/packet.h"
#include "test.h"

void test_secure(void);

#define MAX_Q 512

typedef struct item {
    uint64_t due;
    uint8_t *data;
    size_t len;
} item;

typedef struct link {
    item q[MAX_Q];
    int n;
    uint32_t delay_ms;
    vlink_conn *to;
} link;

static void link_send(void *ctx, const uint8_t *pkt, size_t len) {
    link *l = (link *)ctx;
    item *it;
    if (l->n >= MAX_Q) return;
    it = &l->q[l->n];
    it->data = (uint8_t *)malloc(len);
    if (!it->data) return;
    memcpy(it->data, pkt, len);
    it->len = len;
    it->due = l->delay_ms;
    l->n++;
}

static void dirk_tick2(link *l, vlink_conn *c, uint64_t now) {
    l->delay_ms += (uint32_t)now;
    (void)vlink_conn_tick(c, now, link_send, l);
    l->delay_ms -= (uint32_t)now;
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

typedef struct dir {
    link l;
    uint64_t base;
} dir;

static void dirk_tick2(link *l, vlink_conn *c, uint64_t now);

static void dir_flush(dir *d, vlink_conn *c, uint64_t now) {
    d->l.delay_ms += (uint32_t)now;
    (void)vlink_conn_flush(c, now, link_send, &d->l);
    d->l.delay_ms -= (uint32_t)now;
}

/* The connection keeps this pointer for the life of the handshake, so the
 * state must outlive setup(); a stack local here corrupts the test. */
static uint64_t rng_state_a;
static uint64_t rng_state_b;
static uint64_t test_rng(void *ctx) {
    uint64_t x = *(uint64_t *)ctx;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *(uint64_t *)ctx = x;
    return x * UINT64_C(2685821657736338717);
}

static uint32_t seed_of(uint8_t v) {
    uint8_t s[4] = {v, 0x33, 0x77, 0xaa};
    uint32_t out;
    memcpy(&out, s, 4);
    return out;
}

/* Runs the handshake; returns 1 when both sides are done. */
static int run_handshake(vlink_conn *a, vlink_conn *b, dir *ab, dir *ba, uint64_t limit) {
    uint64_t t;
    if (!vlink_conn_handshake_done(a)) vlink_conn_begin_handshake(a);
    for (t = 0; t < limit; t++) {
        link_advance(&ab->l, t);
        link_advance(&ba->l, t);
        dir_flush(ab, a, t);
        dir_flush(ba, b, t);
        if (vlink_conn_handshake_done(a) && vlink_conn_handshake_done(b)) {
            return 1;
        }
        if (vlink_conn_state(a) == VLINK_CONN_CLOSED || vlink_conn_state(b) == VLINK_CONN_CLOSED) {
            return 0;
        }
    }
    return 0;
}

static void setup(vlink_conn **a_out, vlink_conn **b_out, dir *ab, dir *ba, const uint8_t *psk_a,
                  const uint8_t *psk_b, uint8_t mode) {
    static uint8_t priv_a[32];
    static uint8_t priv_b[32];
    vlink_conn *a;
    vlink_conn *b;

    memset(priv_a, 0x11, sizeof priv_a);
    memset(priv_b, 0x22, sizeof priv_b);
    rng_state_a = seed_of(1);
    rng_state_b = seed_of(2);
    a = vlink_conn_new_secure(VLINK_ROLE_DIALER, 1, 2, 1200, priv_a, psk_a, mode, "peer-a", test_rng,
                              &rng_state_a);
    b = vlink_conn_new_secure(VLINK_ROLE_ACCEPTOR, 2, 1, 1200, priv_b, psk_b, mode, "peer-b", test_rng,
                              &rng_state_b);
    CHECK(a != NULL);
    CHECK(b != NULL);

    memset(ab, 0, sizeof *ab);
    memset(ba, 0, sizeof *ba);
    ab->l.to = b;
    ba->l.to = a;
    ab->l.delay_ms = 5;
    ba->l.delay_ms = 5;
    *a_out = a;
    *b_out = b;
}

static void test_handshake_and_data(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk[32];
    uint8_t *buf = (uint8_t *)malloc(200000);
    uint8_t *out = (uint8_t *)malloc(200000);
    size_t got = 0;
    uint64_t t;

    memset(psk, 0x42, sizeof psk);
    setup(&a, &b, &ab, &ba, psk, psk, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000) == 1);
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN);
    CHECK(vlink_conn_state(b) == VLINK_CONN_OPEN);

    memset(buf, 0xc3, 200000);
    CHECK(vlink_conn_queue(a, buf, 200000) == NULL);

    for (t = 0; t < 20000 && got < 200000; t++) {
        size_t n;
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        n = vlink_conn_read(b, out + got, 200000 - got);
        got += n;
    }
    CHECK_EQ_U64(got, 200000);
    CHECK(memcmp(buf, out, 200000) == 0);

    free(buf);
    free(out);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_wrong_psk(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk_a[32];
    uint8_t psk_b[32];

    memset(psk_a, 0x42, sizeof psk_a);
    memset(psk_b, 0x43, sizeof psk_b);
    setup(&a, &b, &ab, &ba, psk_a, psk_b, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 5000) == 0);
    /* At least one side must have given up rather than silently proceeding. */
    CHECK(vlink_conn_state(a) == VLINK_CONN_CLOSED || vlink_conn_state(b) == VLINK_CONN_CLOSED);

    vlink_conn_free(a);
    vlink_conn_free(b);
}

static uint8_t cap_buf[2048];
static size_t cap_len;
static void cap_send(void *ctx, const uint8_t *pkt, size_t len) {
    (void)ctx;
    if (cap_len == 0 && len <= sizeof cap_buf) {
        memcpy(cap_buf, pkt, len);
        cap_len = len;
    }
}

static void test_replay_rejected(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk[32];
    uint8_t data[64];
    uint8_t out[128];

    memset(psk, 0x42, sizeof psk);
    memset(data, 0x66, sizeof data);
    cap_len = 0;
    setup(&a, &b, &ab, &ba, psk, psk, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000) == 1);

    CHECK(vlink_conn_queue(a, data, sizeof data) == NULL);
    CHECK(vlink_conn_flush(a, 100, cap_send, NULL) == 0);
    CHECK(cap_len > 0);

    /* The same ciphertext twice: the second copy must be dropped by the
     * replay window, not delivered again. */
    CHECK(vlink_conn_input(b, 100, cap_buf, cap_len) == 0);
    CHECK(vlink_conn_input(b, 100, cap_buf, cap_len) == 0);
    CHECK_EQ_U64(vlink_conn_read(b, out, sizeof out), sizeof data);
    CHECK(memcmp(out, data, sizeof data) == 0);

    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* A close must reach the peer: sealing happens before the keys are wiped. */
static void test_close_reaches_peer(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk[32];
    uint64_t t;

    memset(psk, 0x42, sizeof psk);
    setup(&a, &b, &ab, &ba, psk, psk, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000) == 1);

    vlink_conn_close(a, 0x01, "bye");
    for (t = 100; t < 400; t++) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        if (vlink_conn_state(b) == VLINK_CONN_CLOSED) break;
    }
    CHECK_EQ_U64(vlink_conn_state(b), VLINK_CONN_CLOSED);
    CHECK(strcmp(vlink_conn_close_reason(b), "bye") == 0);

    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* A plaintext Initial close must not kill an authenticated session. */
static void test_plaintext_close_ignored(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk[32];
    vbuf frames;
    vbuf pkt;

    memset(psk, 0x42, sizeof psk);
    setup(&a, &b, &ab, &ba, psk, psk, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000) == 1);

    vbuf_init(&frames);
    vbuf_init(&pkt);
    CHECK(vframe_connection_close(&frames, 0x01, 0, "spoofed") == 0);
    CHECK(vpacket_write_initial(&pkt, 2, 1, 0, 0x01, frames.p, frames.len) == 0);
    (void)vlink_conn_input(b, 300, pkt.p, pkt.len);
    CHECK_EQ_U64(vlink_conn_state(b), VLINK_CONN_OPEN);
    vbuf_free(&frames);
    vbuf_free(&pkt);

    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* The transfer stream (id 8) carries bulk bytes next to the control stream. */
static void test_transfer_stream(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk[32];
    uint8_t *buf = (uint8_t *)malloc(100000);
    uint8_t *out = (uint8_t *)malloc(100000);
    size_t got = 0;
    uint64_t t;
    size_t i;

    memset(psk, 0x42, sizeof psk);
    for (i = 0; i < 100000; i++) buf[i] = (uint8_t)(i * 17 + 3);
    setup(&a, &b, &ab, &ba, psk, psk, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000) == 1);

    CHECK(vlink_conn_xfer_open(a) == NULL);
    CHECK(vlink_conn_xfer_write(a, buf, 100000) == NULL);
    CHECK(vlink_conn_xfer_finish(a) == NULL);

    /* The handshake above ran to ~15 ms; keep the clock monotonic. */
    for (t = 1000; t < 40000 && got < 100000; t++) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
        dirk_tick2(&ab.l, a, t);
        dirk_tick2(&ba.l, b, t);
        got += vlink_conn_xfer_read(b, out + got, 100000 - got);
    }
    CHECK_EQ_U64(got, 100000);
    CHECK(memcmp(buf, out, 100000) == 0);
    CHECK(vlink_conn_xfer_eof(b) == 1);

    free(buf);
    free(out);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* A second path is probed, validated, and then carries the data. */
static void test_path_migration(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk[32];
    uint64_t t;
    uint8_t data[64];
    uint8_t out[64];
    vlink_packet pkt;

    memset(psk, 0x42, sizeof psk);
    setup(&a, &b, &ab, &ba, psk, psk, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000) == 1);

    CHECK(vlink_conn_path_add(a, 1) == 0);
    CHECK_EQ_U64(vlink_conn_path_count(a), 2);
    /* The peer learns the new path from PATH_ADD, not by hand. */
    {
        uint64_t u;
        for (u = 1000; u < 1100 && vlink_conn_path_count(b) < 2; u++) {
            link_advance(&ab.l, u);
            link_advance(&ba.l, u);
            dir_flush(&ab, a, u);
            dir_flush(&ba, b, u);
        }
    }
    CHECK_EQ_U64(vlink_conn_path_count(b), 2);
    CHECK(vlink_conn_last_rx_ok(b));
    (void)vlink_conn_input(b, 1100, (const uint8_t *)"", 0);
    CHECK(!vlink_conn_last_rx_ok(b));
    CHECK(vlink_conn_path_probe(a, 1, 1200) == 0);

    for (t = 1200; t < 1400 && !vlink_conn_path_validated(a, 1); t++) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
    }
    CHECK_EQ_U64(vlink_conn_path_validated(a, 1), 1);
    CHECK_EQ_U64(vlink_conn_path_active(a), 1);

    /* The header now carries path id 1 (docs/03 §1.2). */
    memset(data, 0x31, sizeof data);
    CHECK(vlink_conn_queue(a, data, sizeof data) == NULL);
    dir_flush(&ab, a, 1150);
    {
        int i;
        int saw_path = 0;
        for (i = 0; i < ab.l.n; i++) {
            if (vpacket_parse(ab.l.q[i].data, ab.l.q[i].len, 16, &pkt) == 0 && pkt.has_path &&
                pkt.path_id == 1)
                saw_path = 1;
        }
        CHECK_EQ_U64(saw_path, 1);
    }

    /* And the bytes still arrive through the normal link. */
    {
        size_t got = 0;
        uint64_t u;
        for (u = 1150; u < 1400 && got < sizeof data; u++) {
            link_advance(&ab.l, u);
            link_advance(&ba.l, u);
            dir_flush(&ba, b, u);
            got += vlink_conn_read(b, out + got, sizeof data - got);
        }
        CHECK_EQ_U64(got, sizeof data);
        CHECK(memcmp(out, data, sizeof data) == 0);
    }

    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* T4-3: Lane C is sent twice; losing the primary copy still delivers. */
static void test_lane_c_redundancy(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t psk[32];
    uint64_t t;
    uint8_t data[100];
    uint8_t out[128];
    int saw_primary = 0, saw_backup = 0;
    int i;

    memset(psk, 0x42, sizeof psk);
    setup(&a, &b, &ab, &ba, psk, psk, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000) == 1);
    CHECK(vlink_conn_path_add(a, 1) == 0);
    CHECK(vlink_conn_path_add(b, 1) == 0);
    CHECK(vlink_conn_path_probe(a, 1, 1000) == 0);
    for (t = 1000; t < 1200 && !vlink_conn_path_validated(a, 1); t++) {
        link_advance(&ab.l, t);
        link_advance(&ba.l, t);
        dir_flush(&ab, a, t);
        dir_flush(&ba, b, t);
    }
    CHECK_EQ_U64(vlink_conn_path_validated(a, 1), 1);
    /* Validation may have made path 1 active; keep 0 as primary and 1 as the
     * redundant copy. */
    CHECK(vlink_conn_path_use(a, 0) == 0);
    CHECK(vlink_conn_set_redundant(a, 1, 1) == 0);

    memset(data, 0x5e, sizeof data);
    CHECK(vlink_conn_queue(a, data, sizeof data) == NULL);
    dir_flush(&ab, a, 1100);
    for (i = 0; i < ab.l.n; i++) {
        vlink_packet qp;
        if (vpacket_parse(ab.l.q[i].data, ab.l.q[i].len, 16, &qp) == 0) {
            if (qp.path_id == 0) saw_primary = i;
            if (qp.path_id == 1) saw_backup = i;
        }
    }
    CHECK(saw_primary >= 0);
    CHECK(saw_backup >= 0);

    /* Deliver only the backup copy. */
    CHECK(vlink_conn_input(b, 1110, ab.l.q[saw_backup].data, ab.l.q[saw_backup].len) == 0);
    CHECK_EQ_U64(vlink_conn_read(b, out, sizeof out), sizeof data);
    CHECK(memcmp(out, data, sizeof data) == 0);

    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Two authenticated paths, asymmetric RTT, optional black hole on path zero. */
static void mobile_step(dir *ab, dir *ba, vlink_conn *a, vlink_conn *b,
                        uint64_t t, int drop, unsigned extra) {
    link_advance(&ab->l, t);
    link_advance(&ba->l, t);
    int start = ab->l.n;
    dirk_tick2(&ab->l, a, t);
    dir_flush(ab, a, t);
    for (int i = ab->l.n - 1; i >= start; --i) {
        item *p = &ab->l.q[i];
        vlink_packet pkt;
        CHECK(vpacket_parse(p->data, p->len, 16, &pkt) == 0);
        if (pkt.has_path && pkt.path_id != 0) continue;
        if (drop) {
            free(p->data);
            *p = ab->l.q[--ab->l.n];
        } else p->due += extra;
    }
    dir_flush(ba, b, t);
}

static void test_mobile_quality(void) {
    vlink_conn *a, *b;
    dir ab, ba;
    uint8_t key[32] = {7};
    vlink_path_quality q, backup;
    setup(&a, &b, &ab, &ba, key, key, 0x02);
    CHECK(run_handshake(a, b, &ab, &ba, 2000));
    CHECK(!vlink_conn_path_add_trusted(a, 1));
    CHECK(!vlink_conn_path_add_trusted(b, 1));
    ab.l.delay_ms = ba.l.delay_ms = 10;
    CHECK(vl_conn_activity(a, VLINK_ACTIVITY_INTERACTIVE, 1000) == VLINK_OK);
    CHECK(vl_conn_quality(a, 2, 1000, &q) == VLINK_E_INVALID_ARGUMENT);
    for (uint64_t t = 1000; t < 1200; ++t) mobile_step(&ab, &ba, a, b, t, 0, 0);
    CHECK(!vl_conn_quality(a, 0, 1200, &q) && q.warm && q.active && q.smoothed_ms == 20);
    CHECK(!vl_conn_quality(a, 1, 1200, &backup) && backup.warm && backup.replies == 1);
    CHECK(vlink_conn_timeout_ms(a, 1200) == 1820);
    vl_conn_network(a, VLINK_NET_METERED, 1200);
    CHECK(vlink_conn_timeout_ms(a, 1200) == 7820);
    vl_conn_network(a, VLINK_NET_CONSTRAINED, 1200);
    CHECK(vlink_conn_timeout_ms(a, 1200) == 11820);
    vl_conn_network(a, 0, 1200);
    CHECK(vlink_conn_timeout_ms(a, 1200) == 1820);
    for (uint64_t t = 1200; t < 3600; ++t) mobile_step(&ab, &ba, a, b, t, 1, 0);
    CHECK(!vl_conn_quality(a, 0, 3600, &q) && q.misses == 2 && !q.warm);
    CHECK(!vl_conn_quality(a, 1, 3600, &backup) && backup.active && backup.warm);
    CHECK(vl_conn_replace_standby(a, 0, 3600) && !vl_conn_replace_standby(a, 1, 3600));
    CHECK(!vlink_conn_queue(a, "after", 5));
    for (uint64_t t = 3600; t < 3700; ++t) mobile_step(&ab, &ba, a, b, t, 1, 0);
    uint8_t data[16];
    CHECK(vlink_conn_read(b, data, sizeof data) == 5 && !memcmp(data, "after", 5));
    CHECK(!vl_conn_activity(a, VLINK_ACTIVITY_BACKGROUND, 3700));
    CHECK(vlink_conn_timeout_ms(a, 3700) == 10000);
    vl_conn_network(a, VLINK_NET_UNAVAILABLE, 3700);
    CHECK(!vl_conn_activity(a, VLINK_ACTIVITY_RESUME, 4000));
    dirk_tick2(&ab.l, a, 7000);
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN && vlink_conn_timeout_ms(a, 7000) != 0);
    CHECK(!vl_conn_activity(a, VLINK_ACTIVITY_BACKGROUND, 7000));
    vl_conn_network(a, VLINK_NET_METERED | VLINK_NET_CHANGED, 7000);
    CHECK(vlink_conn_timeout_ms(a, 7000) > 0);
    vl_conn_network(a, 0, 7002);
    /* The first foreground path report can still be offline after >45 s. */
    vl_conn_network(a, VLINK_NET_UNAVAILABLE, 64700);
    CHECK(!vl_conn_activity(a, VLINK_ACTIVITY_RESUME, 64700));
    dirk_tick2(&ab.l, a, 64999);
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN && vl_conn_wake_deadline(a) == 67700);
    vl_conn_network(a, VLINK_NET_METERED | VLINK_NET_CHANGED, 65000);
    CHECK(vl_conn_wake_deadline(a) == 66800);
    CHECK(!vl_conn_quality(a, 1, 65000, &q) && !q.warm && q.age_ms == UINT64_MAX);
    for (uint64_t t = 65000; t < 65100; ++t) mobile_step(&ab, &ba, a, b, t, 0, 40);
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN);
    CHECK(!vl_conn_quality(a, 1, 65100, &q) && q.warm && q.active && q.rtt_ms == 20);
    CHECK(!vl_conn_quality(a, 0, 65100, &q) && !q.active && q.rtt_ms == 60);
    CHECK(!vl_conn_wake_deadline(a));
    vl_conn_network(a, 0, 65100);
    CHECK(!vlink_conn_path_use(a, 0));
    for (uint64_t t = 65100; t < 77000; ++t) mobile_step(&ab, &ba, a, b, t, 0, 60);
    CHECK(!vl_conn_quality(a, 0, 77000, &q) && q.jitter_ms && q.smoothed_ms < 80);
    CHECK(vlink_conn_path_active(a) == 1);
    /* Black-hole the current carrier with an application frame outstanding. */
    CHECK(!vlink_conn_path_use(a, 0));
    CHECK(!vlink_conn_queue(a, "pending", 7));
    for (uint64_t t = 77000; t < 77300; ++t) mobile_step(&ab, &ba, a, b, t, 1, 0);
    CHECK(vlink_conn_path_active(a) == 1);
    CHECK(vlink_conn_read(b, data, sizeof data) == 7 && !memcmp(data, "pending", 7));
    for (uint64_t t = 77300; t < 77700; ++t) mobile_step(&ab, &ba, a, b, t, 0, 0);
    CHECK(vlink_conn_read(b, data, sizeof data) == 0);
    CHECK(!vlink_conn_path_drop(a, 1));
    CHECK(!vl_conn_quality(a, 1, 77700, &q) && !q.warm && !q.replies);
    CHECK(!vl_conn_activity(a, VLINK_ACTIVITY_RESUME, 78000));
    CHECK(!vl_conn_activity(a, VLINK_ACTIVITY_RESUME, 79000));
    dirk_tick2(&ab.l, a, 79801);
    CHECK(vlink_conn_state(a) == VLINK_CONN_CLOSED);
    link_advance(&ab.l, 80000);
    link_advance(&ba.l, 80000);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

void test_secure(void) {
    test_handshake_and_data();
    test_wrong_psk();
    test_replay_rejected();
    test_close_reaches_peer();
    test_plaintext_close_ignored();
    test_transfer_stream();
    test_path_migration();
    test_lane_c_redundancy();
    test_mobile_quality();
}
