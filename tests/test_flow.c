#include <stdlib.h>
#include <string.h>

#include "core/conn.h"
#include "wire/frame.h"
#include "test.h"

void test_flow(void);

#define QMAX 4096
typedef struct qi { double due; uint8_t *data; size_t len; } qi;
typedef struct ql {
    qi q[QMAX];
    int n;
    double now;
    double busy;
    double delay;
    double loss;
    double rate_kbps;
    size_t queued;
    size_t qcap; /* 0 -> default 24576 (~0.75 BDP for 5 Mbps / 50 ms) */
    unsigned seed;
    vlink_conn *to;
} ql;

static double bit_time_ms(const ql *l, size_t len) {
    double rate = l->rate_kbps > 0 ? l->rate_kbps : 5000.0;
    return (double)len * 8.0 / rate;
}

static void ql_send(void *ctx, const uint8_t *pkt, size_t len) {
    ql *l = (ql *)ctx;
    double due = l->now + l->delay, t = bit_time_ms(l, len);
    qi *it;
    if (l->n >= QMAX) return;
    if (l->loss > 0) {
        l->seed = l->seed * 1103515245u + 12345u;
        if ((double)((l->seed >> 8) % 1000u) / 1000.0 < l->loss) return;
    }
    /* A real bottleneck buffer is finite: tail-drop beyond qcap (default 24 KiB). */
    {
        size_t cap = l->qcap > 0 ? l->qcap : 24576u;
        if (l->queued + len > cap) return;
    }
    l->queued += len;
    if (due < l->busy) due = l->busy;
    l->busy = due + t;
    it = &l->q[l->n++];
    it->due = due + t;
    it->len = len;
    it->data = (uint8_t *)malloc(len);
    memcpy(it->data, pkt, len);
}

static void ql_advance(ql *l) {
    int i = 0;
    while (i < l->n) {
        if (l->q[i].due <= l->now) {
            (void)vlink_conn_input(l->to, (uint64_t)l->now, l->q[i].data, l->q[i].len);
            if (l->queued >= l->q[i].len) l->queued -= l->q[i].len;
            free(l->q[i].data);
            l->q[i] = l->q[--l->n];
        } else i++;
    }
}

static uint64_t rng_state = 9;
static uint64_t rng(void *c) {
    (void)c;
    rng_state = rng_state * 6364136223846793005ull + 1442695040888963407ull;
    return rng_state;
}

static double p99(double *v, int n) {
    int i, j;
    if (n <= 0) return 0;
    for (i = 1; i < n; i++) {
        double k = v[i];
        j = i - 1;
        while (j >= 0 && v[j] > k) {
            v[j + 1] = v[j];
            j--;
        }
        v[j + 1] = k;
    }
    return v[(int)(0.99 * (n - 1))];
}

static int setup_pair(ql *ab, ql *ba, vlink_conn **a, vlink_conn **b, unsigned loss, double delay) {
    static uint8_t pa[32], pb[32], psk[32];
    int t;
    memset(pa, 1, sizeof pa);
    memset(pb, 2, sizeof pb);
    memset(psk, 0x42, sizeof psk);
    memset(ab, 0, sizeof *ab);
    memset(ba, 0, sizeof *ba);
    ab->delay = ba->delay = delay;
    ab->loss = ba->loss = (double)loss / 100.0;
    *a = vlink_conn_new_secure(VLINK_ROLE_DIALER, 1, 2, 1200, pa, psk, 0x02, "a", rng, NULL);
    *b = vlink_conn_new_secure(VLINK_ROLE_ACCEPTOR, 2, 1, 1200, pb, psk, 0x02, "b", rng, NULL);
    ab->to = *b;
    ba->to = *a;
    vlink_conn_begin_handshake(*a);
    for (t = 0; t < 3000; t++) {
        ab->now = ba->now = (double)t;
        vlink_conn_flush(*a, (uint64_t)t, ql_send, ab);
        vlink_conn_flush(*b, (uint64_t)t, ql_send, ba);
        ql_advance(ab);
        ql_advance(ba);
        if (vlink_conn_state(*a) == VLINK_CONN_OPEN && vlink_conn_state(*b) == VLINK_CONN_OPEN)
            return t;
    }
    return 0;
}

/* T2-1: Lane C control at 8 ms while Lane B saturates a 5 Mbps / 50 ms / 2%
 * link; control p99 must stay under 120 ms. */
static void test_t2_control(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    static uint8_t bulk[300000];
    uint8_t out[4096];
    double send_ms[2000], recv_ms[2000], lat[2000];
    int sent = 0, last = -1;
    int t = setup_pair(&ab, &ba, &a, &b, 2, 25);
    size_t read = 0;
    int done = 0;

    memset(send_ms, 0, sizeof send_ms);
    memset(recv_ms, 0, sizeof recv_ms);
    memset(lat, 0, sizeof lat);
    CHECK(t > 0);
    memset(bulk, 0x5a, sizeof bulk);
    CHECK(vlink_conn_xfer_open(a) == NULL);
    CHECK(vlink_conn_xfer_write(a, bulk, sizeof bulk) == NULL);
    CHECK(vlink_conn_xfer_finish(a) == NULL);
    for (; t < 15000; t++) {
        ab.now = ba.now = (double)t;
        /* Measure only while the bulk lane is actually loaded; after EOF the
         * link is idle and the sample would not represent T2-1. */
        if (done && t > 100) break;
        if (t % 8 == 0 && sent < 2000) {
            uint8_t m[32];
            memset(m, 0x40, sizeof m);
            if (vlink_conn_queue(a, m, sizeof m) == NULL) send_ms[sent++] = (double)t;
        }
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        {
            size_t n = vlink_conn_read(b, out, sizeof out);
            size_t i;
            for (i = 0; i < n; i++) {
                if ((read + i) % 32 == 0) {
                    int idx = (int)((read + i) / 32);
                    if (idx > last && idx < sent && recv_ms[idx] == 0) {
                        recv_ms[idx] = (double)t;
                        last = idx;
                    }
                }
            }
            read += n;
        }
        if (vlink_conn_xfer_eof(b) == 1) done = 1;
    }
    CHECK(done == 1);
    {
        int k, n = 0;
        for (k = 0; k < sent; k++) {
            if (recv_ms[k] > 0) lat[n++] = recv_ms[k] - send_ms[k];
        }
        CHECK(n > sent / 2);
        fprintf(stderr, "  T2-1 control p99=%.1f ms (%d/%d msgs)\n", p99(lat, n), n, sent);
        /* Roadmap §3 T2-1: control p99 < 120 ms at 2% loss. */
        CHECK(p99(lat, n) < 120.0);
    }
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* T2-2: pointer at 120 Hz on a 2 ms LAN with 2% loss; p99 < 25 ms. */
static void test_t2_pointer(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    uint8_t out[256];
    double send_ms[800], recv_ms[800], lat[800];
    int sent = 0;
    int t = setup_pair(&ab, &ba, &a, &b, 2, 2);
    int n = 0;

    memset(send_ms, 0, sizeof send_ms);
    memset(recv_ms, 0, sizeof recv_ms);
    memset(lat, 0, sizeof lat);
    CHECK(t > 0);
    for (; t < 6000; t++) {
        ab.now = ba.now = (double)t;
        if (t % 8 == 0 && sent < 800) {
            uint8_t body[21];
            memset(body, 0, sizeof body);
            body[0] = VLINK_MSG_POINTER;
            body[1] = (uint8_t)(sent >> 8);
            body[2] = (uint8_t)sent;
            if (vlink_conn_send_dgram(a, 1, 1, 120, (uint64_t)t, body, sizeof body) == NULL)
                send_ms[sent++] = (double)t;
        }
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        {
            uint8_t lane;
            uint32_t seq;
            while (vlink_conn_recv_dgram(b, &lane, &seq, out, sizeof out) > 0) {
                int idx = ((int)out[1] << 8) | out[2];
                if (idx >= 0 && idx < sent && recv_ms[idx] == 0) recv_ms[idx] = (double)t;
            }
        }
    }
    {
        int k;
        for (k = 0; k < sent; k++) {
            if (recv_ms[k] > 0) lat[n++] = recv_ms[k] - send_ms[k];
        }
        CHECK(n > sent / 2);
        fprintf(stderr, "  T2-2 pointer p99=%.1f ms (%d/%d)\n", p99(lat, n), n, sent);
        CHECK(p99(lat, n) < 25.0);
    }
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* T4-5: bulk transfer plus bidirectional control; no >200 ms stall. */
static void test_t4_file_control(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    static uint8_t bulk[300000];
    uint8_t out[8192];
    int t = setup_pair(&ab, &ba, &a, &b, 1, 10);
    double last = -1, gap = 0;
    double last_b = -1, gap_b = 0;
    int done = 0, reads = 0, reads_b = 0;

    CHECK(t > 0);
    memset(bulk, 0x33, sizeof bulk);
    CHECK(vlink_conn_xfer_open(a) == NULL);
    CHECK(vlink_conn_xfer_write(a, bulk, sizeof bulk) == NULL);
    CHECK(vlink_conn_xfer_finish(a) == NULL);
    for (; t < 12000 && !done; t++) {
        ab.now = ba.now = (double)t;
        if (t % 16 == 0) {
            uint8_t m[16];
            memset(m, 0x21, sizeof m);
            (void)vlink_conn_queue(a, m, sizeof m);
        }
        if (t % 32 == 0) {
            uint8_t m[16];
            memset(m, 0x22, sizeof m);
            (void)vlink_conn_queue(b, m, sizeof m);
        }
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        if (vlink_conn_read(b, out, sizeof out) > 0) {
            if (last >= 0 && (double)t - last > gap) gap = (double)t - last;
            last = (double)t;
            reads++;
        }
        if (vlink_conn_read(a, out, sizeof out) > 0) {
            if (last_b >= 0 && (double)t - last_b > gap_b) gap_b = (double)t - last_b;
            last_b = (double)t;
            reads_b++;
        }
        if (vlink_conn_xfer_eof(b) == 1) done = 1;
    }
    CHECK(done == 1);
    CHECK(reads > 0);
    fprintf(stderr, "  T4-5 control gaps a->b %.1f ms (%d), b->a %.1f ms (%d)\n", gap, reads,
            gap_b, reads_b);
    CHECK(gap < 200.0);
    CHECK(reads_b > 0);
    CHECK(gap_b < 200.0);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Dual-path link: the write callback routes by the conn's current tx path. */
typedef struct dual {
    ql p0;
    ql p1;
    vlink_conn *c;
    int p0_count;
    int p1_count;
} dual;

static void dual_send(void *ctx, const uint8_t *pkt, size_t len) {
    dual *d = (dual *)ctx;
    int p = vlink_conn_tx_path(d->c);
    if (p >= 1) d->p1_count++;
    else d->p0_count++;
    ql_send(p >= 1 ? &d->p1 : &d->p0, pkt, len);
}

static void dual_advance(dual *d, double now) {
    d->p0.now = now;
    d->p1.now = now;
    ql_advance(&d->p0);
    ql_advance(&d->p1);
}

/* T4-3: Lane C is duplicated on a clean backup path while the primary loses
 * 20%; latency stays low and the receiver sees each byte exactly once. */
static void test_t4_redundant(void) {
    dual ab, ba;
    vlink_conn *a, *b;
    static uint8_t pa[32], pb[32], psk[32];
    uint8_t out[8192];
    int t;
    int sent = 0;
    size_t read = 0;
    double send_ms[600], recv_ms[600], lat[600];
    int n = 0;
    int with_backup = 0;

    memset(pa, 1, sizeof pa);
    memset(pb, 2, sizeof pb);
    memset(psk, 0x42, sizeof psk);
    memset(&ab, 0, sizeof ab);
    memset(&ba, 0, sizeof ba);
    memset(send_ms, 0, sizeof send_ms);
    memset(recv_ms, 0, sizeof recv_ms);
    ab.p0.delay = ab.p1.delay = ba.p0.delay = ba.p1.delay = 2;
    ab.p0.loss = 0;
    ba.p0.loss = 0;
    a = vlink_conn_new_secure(VLINK_ROLE_DIALER, 1, 2, 1200, pa, psk, 0x02, "a", rng, NULL);
    b = vlink_conn_new_secure(VLINK_ROLE_ACCEPTOR, 2, 1, 1200, pb, psk, 0x02, "b", rng, NULL);
    ab.c = a;
    ba.c = b;
    ab.p0.to = ab.p1.to = b;
    ba.p0.to = ba.p1.to = a;

    vlink_conn_begin_handshake(a);
    for (t = 0; t < 3000; t++) {
        double now = (double)t;
        ab.p0.now = ab.p1.now = ba.p0.now = ba.p1.now = now;
        vlink_conn_flush(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, dual_send, &ba);
        dual_advance(&ab, now);
        dual_advance(&ba, now);
        if (vlink_conn_state(a) == VLINK_CONN_OPEN && vlink_conn_state(b) == VLINK_CONN_OPEN)
            break;
    }
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN);
    CHECK(vlink_conn_path_add(a, 1) == 0);
    CHECK(vlink_conn_path_add(b, 1) == 0);
    CHECK(vlink_conn_path_probe(a, 1, (uint64_t)t) == 0);
    for (; t < 4000 && !vlink_conn_path_validated(a, 1); t++) {
        double now = (double)t;
        ab.p0.now = ab.p1.now = ba.p0.now = ba.p1.now = now;
        vlink_conn_flush(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, dual_send, &ba);
        dual_advance(&ab, now);
        dual_advance(&ba, now);
    }
    CHECK_EQ_U64(vlink_conn_path_validated(a, 1), 1);
    CHECK(vlink_conn_path_use(a, 0) == 0);
    CHECK(vlink_conn_set_redundant(a, 1, 1) == 0);
    /* Kill the data direction on the primary: only a real backup copy can
     * deliver. (ACKs still travel the other link.) */
    ab.p0.loss = 1.0;

    for (; t < 8000; t++) {
        double now = (double)t;
        ab.p0.now = ab.p1.now = ba.p0.now = ba.p1.now = now;
        if (t % 50 == 0 && sent < 600) {
            uint8_t m[32];
            memset(m, 0x55, sizeof m);
            if (vlink_conn_queue(a, m, sizeof m) == NULL) send_ms[sent++] = now;
        }
        vlink_conn_flush(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, dual_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, dual_send, &ba);
        with_backup = ab.p1_count; /* backup path carried packets */
        dual_advance(&ab, now);
        dual_advance(&ba, now);
        {
            size_t before = read;
            size_t k = vlink_conn_read(b, out, sizeof out);
            size_t i;
            for (i = 0; i < k; i++) {
                if ((before + i) % 32 == 0) {
                    int idx = (int)((before + i) / 32);
                    if (idx < sent && recv_ms[idx] == 0) recv_ms[idx] = now;
                }
            }
            read += k;
        }
    }
    /* No duplicates: redundancy is deduped by stream offset. */
    CHECK(with_backup > 0);
    CHECK(with_backup < sent * 3);
    CHECK_EQ_U64(read, (size_t)sent * 32);
    {
        int k;
        for (k = 0; k < sent; k++) {
            if (recv_ms[k] > 0) lat[n++] = recv_ms[k] - send_ms[k];
        }
        CHECK(n > sent / 2);
        fprintf(stderr, "  T4-3 redundant p99=%.1f ms (%d/%d, primary dead, backup %d pkts)\n", p99(lat, n), n,
                sent, ab.p1_count);
        CHECK(p99(lat, n) < 150.0);
    }
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* T2-3: 20 ms audio frames with 5% loss; delivered frames stay under 150 ms,
 * and sequence gaps let the receiver fill silence. */
static void test_t2_audio(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    uint8_t out[256];
    double send_ms[400], recv_ms[400], lat[400];
    int sent = 0, n = 0;
    int t = setup_pair(&ab, &ba, &a, &b, 5, 10);

    memset(send_ms, 0, sizeof send_ms);
    memset(recv_ms, 0, sizeof recv_ms);
    CHECK(t > 0);
    for (; t < 8000; t++) {
        ab.now = ba.now = (double)t;
        if (t % 20 == 0 && sent < 400) {
            uint8_t body[64];
            memset(body, 0x20, sizeof body);
            body[0] = VLINK_MSG_AUDIO;
            body[1] = (uint8_t)(sent >> 8);
            body[2] = (uint8_t)sent;
            if (vlink_conn_send_dgram(a, 1, 0, 120, (uint64_t)t, body, sizeof body) == NULL)
                send_ms[sent++] = (double)t;
        }
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        {
            uint8_t lane;
            uint32_t seq;
            while (vlink_conn_recv_dgram(b, &lane, &seq, out, sizeof out) > 0) {
                int idx = ((int)out[1] << 8) | out[2];
                if (idx >= 0 && idx < sent && recv_ms[idx] == 0) recv_ms[idx] = (double)t;
            }
        }
    }
    {
        int k;
        for (k = 0; k < sent; k++) {
            if (recv_ms[k] > 0) lat[n++] = recv_ms[k] - send_ms[k];
        }
        CHECK(n > sent / 2);
        fprintf(stderr, "  T2-3 audio p99=%.1f ms, delivered %d/%d at 5%% loss\n", p99(lat, n), n,
                sent);
        CHECK(p99(lat, n) < 150.0);
    }
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* T4-1: the active path dies mid-stream; failover must keep the control lane's
 * gap under 300 ms and the session alive. */
static void test_t4_failover(void) {
    dual ab, ba;
    vlink_conn *a, *b;
    static uint8_t pa[32], pb[32], psk[32];
    uint8_t out[8192];
    int t = 0;
    int sent = 0;
    double last = -1, gap = 0;
    int reads = 0;

    memset(pa, 1, sizeof pa);
    memset(pb, 2, sizeof pb);
    memset(psk, 0x42, sizeof psk);
    memset(&ab, 0, sizeof ab);
    memset(&ba, 0, sizeof ba);
    ab.p0.delay = ab.p1.delay = ba.p0.delay = ba.p1.delay = 2;
    a = vlink_conn_new_secure(VLINK_ROLE_DIALER, 1, 2, 1200, pa, psk, 0x02, "a", rng, NULL);
    b = vlink_conn_new_secure(VLINK_ROLE_ACCEPTOR, 2, 1, 1200, pb, psk, 0x02, "b", rng, NULL);
    ab.c = a;
    ba.c = b;
    ab.p0.to = ab.p1.to = b;
    ba.p0.to = ba.p1.to = a;
    vlink_conn_begin_handshake(a);
    for (t = 0; t < 3000; t++) {
        double now = (double)t;
        ab.p0.now = ab.p1.now = ba.p0.now = ba.p1.now = now;
        vlink_conn_flush(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, dual_send, &ba);
        dual_advance(&ab, now);
        dual_advance(&ba, now);
        if (vlink_conn_state(a) == VLINK_CONN_OPEN && vlink_conn_state(b) == VLINK_CONN_OPEN)
            break;
    }
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN);
    CHECK(vlink_conn_path_add(a, 1) == 0);
    CHECK(vlink_conn_path_add(b, 1) == 0);
    CHECK(vlink_conn_path_probe(a, 1, (uint64_t)t) == 0);
    for (; t < 4000 && !vlink_conn_path_validated(a, 1); t++) {
        double now = (double)t;
        ab.p0.now = ab.p1.now = ba.p0.now = ba.p1.now = now;
        vlink_conn_flush(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, dual_send, &ba);
        dual_advance(&ab, now);
        dual_advance(&ba, now);
    }
    CHECK_EQ_U64(vlink_conn_path_validated(a, 1), 1);
    CHECK(vlink_conn_path_use(a, 0) == 0);

    for (; t < 6000; t++) {
        double now = (double)t;
        ab.p0.now = ab.p1.now = ba.p0.now = ba.p1.now = now;
        if (t == 1500) {
            /* Wi-Fi goes away: both directions of path 0 are dead. */
            CHECK(vlink_conn_current_path(a) == 0);
            ab.p0.loss = 1.0;
            ba.p0.loss = 1.0;
        }
        if (t % 8 == 0 && sent < 600) {
            uint8_t m[32];
            memset(m, 0x66, sizeof m);
            (void)vlink_conn_queue(a, m, sizeof m);
            sent++;
        }
        vlink_conn_flush(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, dual_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, dual_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, dual_send, &ba);
        dual_advance(&ab, now);
        dual_advance(&ba, now);
        if (vlink_conn_read(b, out, sizeof out) > 0) {
            if (last >= 0 && now - last > gap) gap = now - last;
            last = now;
            reads++;
        }
    }
    CHECK(reads > 100);
    fprintf(stderr, "  T4-1 failover max control gap=%.1f ms (%d reads)\n", gap, reads);
    /* Roadmap T4-1: the control lane's gap must stay under 300 ms. */
    CHECK(gap < 300.0);
    CHECK(vlink_conn_current_path(a) == 1);
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Low-rate tail: a large window over a slow link drains slower than the RTO,
 * which used to trigger per-packet "spurious" retransmission storms. */
static void test_long_lowrate(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    static uint8_t chunk[65536];
    static uint8_t out[65536];
    size_t total = 2u * 1024u * 1024u;
    size_t sent = 0, got = 0;
    int t;
    vlink_stats sa;

    rng_state = 424242u;
    t = setup_pair(&ab, &ba, &a, &b, 1, 50);
    CHECK(t > 0);
    ab.rate_kbps = ba.rate_kbps = 5000; /* 5 Mbps: 1 MiB window drains in >200 ms */
    ab.qcap = ba.qcap = 2u << 20;
    memset(chunk, 0x71, sizeof chunk);
    CHECK(vlink_conn_xfer_open(a) == NULL);
    for (; t < 60000 && (sent < total || vlink_conn_xfer_eof(b) != 1); t++) {
        ab.now = ba.now = (double)t;
        if (sent < total) {
            size_t n = total - sent < sizeof chunk ? total - sent : sizeof chunk;
            const char *e = vlink_conn_xfer_write(a, chunk, n);
            if (e == NULL) sent += n;
            else if (strcmp(e, "busy") != 0) { CHECK(0); break; }
        }
        if (sent == total && vlink_conn_xfer_finish(a) == NULL) sent = total;
        if (vlink_conn_flush(a, (uint64_t)t, ql_send, &ab) != 0) { CHECK(0); break; }
        if (vlink_conn_flush(b, (uint64_t)t, ql_send, &ba) != 0) { CHECK(0); break; }
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        for (;;) {
            size_t n = vlink_conn_xfer_read(b, out, sizeof out);
            if (!n) break;
            got += n;
        }
    }
    /* Final drain: the last frames can arrive after the loop's EOF check. */
    for (;;) {
        size_t n = vlink_conn_xfer_read(b, out, sizeof out);
        if (!n) break;
        got += n;
    }
    vlink_conn_get_stats(a, &sa);
    fprintf(stderr, "  lowrate: done t=%d got=%zu sent=%zu retx=%llu\n", t, got, sent,
            (unsigned long long)sa.retransmits);
    CHECK_EQ_U64(got, total);
    CHECK_EQ_U64(vlink_conn_xfer_eof(b), 1);
    /* Loss is 1%; a storm would be many times that. */
    CHECK(sa.retransmits < 200);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static size_t drain_pattern(vlink_conn *b, const uint8_t *pattern, size_t len, size_t got) {
    static uint8_t out[65536];
    size_t n;
    while ((n = vlink_conn_xfer_read(b, out, sizeof out)) != 0) {
        for (size_t j = 0; j < n; ++j) {
            if (out[j] != pattern[(got + j) % len]) {
                CHECK(0);
                break;
            }
        }
        got += n;
    }
    return got;
}

/* 20 MB over a long-RTT lossy link: the flow-control credit must survive a
 * lost MAX_STREAM_DATA (the single-shot frame used to deadlock here). */
static void test_large_lossy(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    static uint8_t chunk[65536];
    size_t total = 20u * 1024u * 1024u;
    size_t sent = 0, got = 0;
    int t;
    uint64_t t0;

    rng_state = 20261210u; /* fixed loss pattern, independent of earlier tests */
    t = setup_pair(&ab, &ba, &a, &b, 1, 50);
    CHECK(t > 0);
    ab.rate_kbps = ba.rate_kbps = 100000; /* 100 Mbps keeps the sim quick */
    ab.qcap = ba.qcap = 2u << 20;         /* ~1.6 BDP for 100 Mbps / 100 ms RTT */
    for (size_t j = 0; j < sizeof chunk; ++j) chunk[j] = (uint8_t)(j ^ (j >> 8));
    CHECK(vlink_conn_xfer_open(a) == NULL);
    t0 = (uint64_t)t;
    {
        uint64_t last = 0;
        for (; t < 90000 && sent < total; t++) {
            ab.now = ba.now = (double)t;
            if (sent < total) {
                size_t n = total - sent < sizeof chunk ? total - sent : sizeof chunk;
                const char *e = vlink_conn_xfer_write(a, chunk, n);
                if (e == NULL) sent += n;
                else if (strcmp(e, "busy") != 0) { CHECK(0); break; }
            }
            if (vlink_conn_flush(a, (uint64_t)t, ql_send, &ab) != 0) {
                fprintf(stderr, "  big: flush(a) failed at t=%d\n", t);
                CHECK(0);
                break;
            }
            if (vlink_conn_flush(b, (uint64_t)t, ql_send, &ba) != 0) {
                fprintf(stderr, "  big: flush(b) failed at t=%d\n", t);
                CHECK(0);
                break;
            }
            vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
            vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
            ql_advance(&ab);
            ql_advance(&ba);
            /* EOF means "everything received", not "everything read": drain the
             * buffer, otherwise the tail is still queued when the loop ends. */
            got = drain_pattern(b, chunk, sizeof chunk, got);
            if ((uint64_t)t - last >= 5000) {
                vlink_stats sa, sb;
                vlink_conn_dbg da;
                vlink_conn_get_stats(a, &sa);
                vlink_conn_get_stats(b, &sb);
                vlink_conn_debug(a, (uint64_t)t, &da);
                fprintf(stderr,
                        "  big: t=%d sent=%zu got=%zu cwnd=%u srtt=%u rto=%u inflight=%d "
                        "retx=%llu(fast=%llu rto=%llu spur=%llu) b_recv=%llu "
                        "unack=%d first_off=%llu first_pn=%u retx_cnt=%u lost=%u "
                        "xsbase=%llu xslen=%zu xsmax=%llu xsnxt=%llu xact=%d xcmax=%llu xcnxt=%llu xrlen=%zu xread=%llu a_sent=%llu\n",
                        t, sent, got, da.cwnd, da.srtt, da.rto, da.ninflight,
                        (unsigned long long)sa.retransmits, (unsigned long long)da.fast_retx,
                        (unsigned long long)da.rto_retx, (unsigned long long)da.spurious_retx,
                        (unsigned long long)sb.packets_received, da.unacked_xfer,
                        (unsigned long long)da.first_unacked_off, da.first_unacked_pn,
                        (unsigned)da.first_unacked_retx, (unsigned)da.first_unacked_lost,
                        (unsigned long long)da.xsbase, da.xslen,
                        (unsigned long long)da.xsnd_max, (unsigned long long)da.xsnd_nxt,
                        da.xfer_active,
                        (unsigned long long)da.xrcv_max, (unsigned long long)da.xrcv_next,
                        da.xrlen, (unsigned long long)da.xfer_read,
                        (unsigned long long)sa.packets_sent);
                last = (uint64_t)t;
            }
        }
    }
    CHECK_EQ_U64(sent, total);
    CHECK(vlink_conn_xfer_finish(a) == NULL);
    for (; t < 90000 && vlink_conn_xfer_eof(b) != 1; t++) {
        ab.now = ba.now = (double)t;
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        got = drain_pattern(b, chunk, sizeof chunk, got);
    }
    /* EOF means "everything received": the tail can still be queued, so drain
     * before comparing against the total. */
    got = drain_pattern(b, chunk, sizeof chunk, got);
    CHECK_EQ_U64(got, total);
    CHECK_EQ_U64(vlink_conn_xfer_eof(b), 1);
    {
        vlink_stats sa, sb;
        vlink_conn_dbg da;
        vlink_conn_get_stats(a, &sa);
        vlink_conn_get_stats(b, &sb);
        vlink_conn_debug(a, (uint64_t)t, &da);
        fprintf(stderr,
                "  big: done in %d ms, got=%zu retx=%llu(fast=%llu rto=%llu spur=%llu)\n",
                t - (int)t0, got, (unsigned long long)sa.retransmits,
                (unsigned long long)da.fast_retx, (unsigned long long)da.rto_retx,
                (unsigned long long)da.spurious_retx);
        /* At 2% loss over a BDP-matched buffer, retransmits must stay near the
         * true loss rate (no retransmission storm). */
        CHECK(sa.retransmits < sb.packets_received / 10u);
        /* RTO repairs tail losses and late originals look "spurious"; both are
         * legitimate at 1% loss, but must stay a small share of retransmits. */
        CHECK(da.rto_retx <= sa.retransmits / 2u);
        CHECK(da.spurious_retx <= sa.retransmits / 4u + 1u);
    }
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Two paths per direction: path 0 behaves like a lossy UDP path, path 1 is the
 * "reliable carrier" (the congestion controller is bypassed while it is in use).
 * The carrier policy must migrate to path 1 while path 0 drops packets, come
 * back once it recovers, and not thrash when it flaps. */
typedef struct {
    vlink_conn *from;
    ql *path[2];
} two_path;

static void two_path_send(void *ctx, const uint8_t *pkt, size_t len) {
    two_path *d = (two_path *)ctx;
    int idx = vlink_conn_tx_path(d->from);
    if (idx < 0 || idx > 1) idx = 0;
    ql_send(d->path[idx], pkt, len);
}

#define RELIABLE_PATH_ID 0x54435001u

static void test_carrier_policy(void) {
    static ql ab[2], ba[2];
    vlink_conn *a, *b;
    two_path da, db;
    static uint8_t pa[32], pb[32], psk[32];
    static uint8_t chunk[65536], out[65536];
    size_t total = 512u << 10;
    size_t sent = 0, got = 0;
    int t = 0, i, phase;
    int saw_reliable = 0, saw_back = 0, switches = 0, last = 0;
    int start, flap = 0, mismatch = 0;

    memset(pa, 1, sizeof pa);
    memset(pb, 2, sizeof pb);
    memset(psk, 0x42, sizeof psk);
    for (i = 0; i < (int)sizeof chunk; i++) chunk[i] = (uint8_t)(i * 31 + i / 256);
    for (i = 0; i < 2; i++) {
        memset(&ab[i], 0, sizeof ab[i]);
        memset(&ba[i], 0, sizeof ba[i]);
        ab[i].delay = ba[i].delay = 20;
        ab[i].rate_kbps = ba[i].rate_kbps = 100000;
        ab[i].qcap = ba[i].qcap = 1u << 20;
    }
    a = vlink_conn_new_secure(VLINK_ROLE_DIALER, 1, 2, 1200, pa, psk, 0x02, "a", rng, NULL);
    b = vlink_conn_new_secure(VLINK_ROLE_ACCEPTOR, 2, 1, 1200, pb, psk, 0x02, "b", rng, NULL);
    CHECK(a != NULL && b != NULL);
    if (!a || !b) return;
    for (i = 0; i < 2; i++) {
        ab[i].to = b;
        ba[i].to = a;
    }
    da.from = a;
    da.path[0] = &ab[0];
    da.path[1] = &ab[1];
    db.from = b;
    db.path[0] = &ba[0];
    db.path[1] = &ba[1];
    vlink_conn_begin_handshake(a);
    for (t = 0; t < 3000; t++) {
        ab[0].now = ab[1].now = ba[0].now = ba[1].now = (double)t;
        vlink_conn_flush(a, (uint64_t)t, two_path_send, &da);
        vlink_conn_flush(b, (uint64_t)t, two_path_send, &db);
        ql_advance(&ab[0]);
        ql_advance(&ab[1]);
        ql_advance(&ba[0]);
        ql_advance(&ba[1]);
        if (vlink_conn_state(a) == VLINK_CONN_OPEN && vlink_conn_state(b) == VLINK_CONN_OPEN) break;
    }
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN);
    /* The reliable carrier joins after the handshake, exactly like the node does
     * when a TCP carrier is attached to an existing session. */
    CHECK(vlink_conn_path_add_trusted(a, RELIABLE_PATH_ID) == 0);
    CHECK(vlink_conn_path_add_trusted(b, RELIABLE_PATH_ID) == 0);
    vlink_conn_set_reliable_path(a, 1, 1);
    vlink_conn_set_reliable_path(b, 1, 1);

    start = t;
    for (phase = 0; phase < 3; phase++) {
        int round;
        if (phase == 2) flap = t;
        /* phase 0: path 0 drops most packets; phase 1: it recovers;
         * phase 2: it flaps, one second lossy / one second clean. */
        for (round = 0; round < (phase == 2 ? 8 : 2); round++) {
            int finish = 0, until = t + (phase == 1 ? 9000 : 1000);
            sent = 0;
            got = 0;
            CHECK(vlink_conn_xfer_open(a) == NULL);
            for (; t < until + 6000; t++) {
                int lossy = phase == 0 || (phase == 2 && ((t - flap) / 1000) % 2 == 0);
                /* Keep ACKs flowing in phase 0 to isolate loss from silence. */
                ab[0].loss = phase == 0 ? 0.4 : (lossy ? 0.7 : 0.0);
                ba[0].loss = phase == 2 ? ab[0].loss : 0;
                ab[0].now = ab[1].now = ba[0].now = ba[1].now = (double)t;
                if (sent < total) {
                    size_t n = total - sent < sizeof chunk ? total - sent : sizeof chunk;
                    const char *e = vlink_conn_xfer_write(a, chunk, n);
                    if (e == NULL) sent += n;
                    else if (strcmp(e, "busy") != 0) { CHECK(0); break; }
                }
                if (sent == total && !finish) {
                    CHECK(vlink_conn_xfer_finish(a) == NULL);
                    finish = 1;
                }
                if (vlink_conn_flush(a, (uint64_t)t, two_path_send, &da) != 0) { CHECK(0); break; }
                if (vlink_conn_flush(b, (uint64_t)t, two_path_send, &db) != 0) { CHECK(0); break; }
                vlink_conn_tick(a, (uint64_t)t, two_path_send, &da);
                vlink_conn_tick(b, (uint64_t)t, two_path_send, &db);
                ql_advance(&ab[0]);
                ql_advance(&ab[1]);
                ql_advance(&ba[0]);
                ql_advance(&ba[1]);
                for (;;) {
                    size_t n = vlink_conn_xfer_read(b, out, sizeof out);
                    if (!n) break;
                    for (size_t j = 0; j < n; j++)
                        if (out[j] != chunk[(got + j) % sizeof chunk]) mismatch = 1;
                    got += n;
                }
                {
                    int cur = vlink_conn_current_path(a);
                    if (cur != last) {
                        const char *why = vlink_conn_policy_reason(a);
                        fprintf(stderr, "  path: +%d ms phase=%d %d->%d %s\n", t-start, phase, last, cur, why);
                        if (phase == 0 && cur == 1 && t-start <= 3000 && !strcmp(why, "loss->reliable")) saw_reliable = 1;
                        if (phase == 1 && cur == 0 && !strcmp(why, "reliable->healthy")) saw_back = 1;
                        switches++;
                        last = cur;
                    }
                }
                if (t + 1 >= until && finish && !vlink_conn_xfer_active(a) &&
                    vlink_conn_xfer_eof(b) && got == total) { t++; break; }
            }
            CHECK_EQ_U64(got, total);
            CHECK(!vlink_conn_xfer_active(a) && vlink_conn_xfer_eof(b));
        }
    }
    fprintf(stderr, "  carrier-policy: switches=%d saw_reliable=%d saw_back=%d\n", switches,
            saw_reliable, saw_back);
    /* The policy must have moved to the reliable path while path 0 was lossy,
     * come back when it recovered, and stayed bounded under flapping. */
    CHECK(saw_reliable);
    CHECK(saw_back);
    CHECK(!mismatch);
    CHECK(switches <= 6);
    for (i = 0; i < 2; i++) {
        while (ab[i].n) free(ab[i].q[--ab[i].n].data);
        while (ba[i].n) free(ba[i].q[--ba[i].n].data);
    }
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Two transfers back to back on one connection: the second may only start when
 * the receiver sees the explicit OPEN marker (and has drained the first). */
static void test_xfer_reopen(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    static uint8_t chunk[65536];
    static uint8_t out[65536];
    size_t total = 1u << 20;
    int t;
    int round;

    rng_state = 777u;
    t = setup_pair(&ab, &ba, &a, &b, 1, 50);
    CHECK(t > 0);
    ab.rate_kbps = ba.rate_kbps = 100000;
    memset(chunk, 0x5c, sizeof chunk);
    for (round = 0; round < 2; round++) {
        size_t sent = 0, got = 0;
        /* Offsets are monotonic, so the second transfer starts where the first
         * ended: no signal, and late duplicates cannot restart the stream. */
        CHECK(vlink_conn_xfer_open(a) == NULL);
        /* Drive on the byte counters: the EOF flag still belongs to the
         * previous transfer until the new one activates. Also wait for the
         * sender to retire all segments; receiver EOF can precede the ACK. */
        for (; t < 60000 && (sent < total || got < total || !vlink_conn_xfer_done(a)); t++) {
            ab.now = ba.now = (double)t;
            if (sent < total) {
                size_t n = total - sent < sizeof chunk ? total - sent : sizeof chunk;
                const char *e = vlink_conn_xfer_write(a, chunk, n);
                if (e == NULL) sent += n;
                else if (strcmp(e, "busy") != 0) { CHECK(0); break; }
            }
            if (sent == total && vlink_conn_xfer_finish(a) == NULL) sent = total;
            if (vlink_conn_flush(a, (uint64_t)t, ql_send, &ab) != 0) { CHECK(0); break; }
            if (vlink_conn_flush(b, (uint64_t)t, ql_send, &ba) != 0) { CHECK(0); break; }
            vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
            vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
            ql_advance(&ab);
            ql_advance(&ba);
            for (;;) {
                size_t n = vlink_conn_xfer_read(b, out, sizeof out);
                if (!n) break;
                got += n;
            }
        }
        for (;;) {
            size_t n = vlink_conn_xfer_read(b, out, sizeof out);
            if (!n) break;
            got += n;
        }
        fprintf(stderr, "  reopen round=%d sent=%zu got=%zu\n", round, sent, got);
        CHECK(vlink_conn_xfer_done(a) && !vlink_conn_xfer_active(a));
        CHECK_EQ_U64(vlink_conn_xfer_acked(a), total * (size_t)(round + 1));
        CHECK_EQ_U64(sent, total);
        CHECK_EQ_U64(got, total);
        CHECK_EQ_U64(vlink_conn_xfer_eof(b), 1);
    }
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Regression: a single-frame transfer (data + FIN in the first packet) arrives
 * before the receiver has drained the previous transfer. The FIN must survive
 * the OOO hold and fire EOF once the previous transfer is read out. */
static void test_xfer_reopen_single_frame_fin(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    uint8_t first[2048], second[64], out[4096];
    int t;
    size_t got1 = 0, got2 = 0;

    rng_state = 888u;
    t = setup_pair(&ab, &ba, &a, &b, 0, 10);
    CHECK(t > 0);
    memset(first, 0x31, sizeof first);
    memset(second, 0x62, sizeof second);

    CHECK(vlink_conn_xfer_open(a) == NULL);
    CHECK(vlink_conn_xfer_write(a, first, sizeof first) == NULL);
    CHECK(vlink_conn_xfer_finish(a) == NULL);
    for (; t < 5000 && vlink_conn_xfer_eof(b) != 1; t++) {
        ab.now = ba.now = (double)t;
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
    }
    CHECK_EQ_U64(vlink_conn_xfer_eof(b), 1);

    /* Deliberately do NOT drain `b` yet; send a 64-byte single-frame transfer. */
    for (; t < 6000 && vlink_conn_xfer_active(a); t++) {
        ab.now = ba.now = (double)t;
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
    }
    CHECK(vlink_conn_xfer_open(a) == NULL);
    CHECK(vlink_conn_xfer_write(a, second, sizeof second) == NULL);
    CHECK(vlink_conn_xfer_finish(a) == NULL);
    for (; t < 7000 && vlink_conn_xfer_active(a); t++) {
        ab.now = ba.now = (double)t;
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
    }
    /* Now drain the first transfer; the held second transfer must activate
     * with its FIN intact. */
    got1 = vlink_conn_xfer_read(b, out, sizeof first);
    CHECK_EQ_U64(got1, sizeof first);
    CHECK(memcmp(out, first, sizeof first) == 0);
    got2 = vlink_conn_xfer_read(b, out, sizeof out);
    CHECK_EQ_U64(got2, sizeof second);
    CHECK(memcmp(out, second, sizeof second) == 0);
    CHECK_EQ_U64(vlink_conn_xfer_eof(b), 1);

    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_lost_fin(int empty) {
    ql ab, ba;
    vlink_conn *a, *b;
    uint8_t byte = 0;
    int t = setup_pair(&ab, &ba, &a, &b, 0, 10);
    CHECK(t > 0);
    CHECK(vlink_conn_xfer_open(a) == NULL);
    if (!empty) CHECK(vlink_conn_xfer_write(a, "x", 1) == NULL);
    for (; t < 3000; t++) {
        ab.now = ba.now = t;
        if (t == 500) {
            CHECK_EQ_U64(vlink_conn_xfer_read(b, &byte, 1), empty ? 0 : 1);
            CHECK((empty || byte == 'x') && !vlink_conn_xfer_eof(b));
            CHECK_EQ_U64(vlink_conn_xfer_acked(a), empty ? 0 : 1);
            CHECK(vlink_conn_xfer_finish(a) == NULL);
            ab.loss = 1; /* Only the standalone FIN is due. */
        }
        vlink_conn_flush(a, t, ql_send, &ab);
        ab.loss = 0;
        vlink_conn_flush(b, t, ql_send, &ba);
        vlink_conn_tick(a, t, ql_send, &ab);
        vlink_conn_tick(b, t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
    }
    CHECK(vlink_conn_xfer_eof(b));
    CHECK(!vlink_conn_xfer_active(a));
    CHECK(vlink_conn_xfer_open(a) == NULL);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Measure during contention separately from eventual delivery after the load stops. */
static void test_lane_contention(int realtime) {
    static uint8_t file[300000];
    uint8_t body[1000] = {0}, out[4096], lane;
    uint32_t seq;
    ql ab, ba;
    vlink_conn *a, *b;
    double lat[100];
    size_t total = 0, file_busy = 0;
    int count = 0, ctrl_busy = 0, received = 0;
    uint64_t saved = rng_state;
    rng_state = 9;
    int start = setup_pair(&ab, &ba, &a, &b, 0, 25);
    CHECK(start > 0);
    ab.rate_kbps = ba.rate_kbps = 100000;
    ab.qcap = ba.qcap = 1024 * 1024;
    memset(file, 0x5a, sizeof file);
    CHECK(!vlink_conn_xfer_open(a));
    CHECK(!vlink_conn_xfer_write(a, file, sizeof file));
    CHECK(!vlink_conn_xfer_finish(a));
    for (int i = 0; i < 4000; ++i) {
        int t = start + i;
        ab.now = ba.now = t;
        if (i < 2000 && i % 20 == 0) {
            uint8_t id = (uint8_t)(i / 20);
            CHECK(!vlink_conn_queue(a, &id, 1));
        }
        if (i < 2000 && realtime)
            CHECK(!vlink_conn_send_dgram(a, VLINK_LANE_REALTIME, 0, 30, t, body, sizeof body));
        CHECK(!vlink_conn_flush(a, t, ql_send, &ab));
        CHECK(!vlink_conn_flush(b, t, ql_send, &ba));
        vlink_conn_tick(a, t, ql_send, &ab);
        vlink_conn_tick(b, t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        size_t n = vlink_conn_read(b, out, sizeof out);
        for (size_t j = 0; j < n; ++j) {
            CHECK(count < 100 && out[j] == count);
            if (count < 100) lat[count] = i - count * 20;
            ++count;
        }
        while (vlink_conn_recv_dgram(b, &lane, &seq, out, sizeof out) > 0) ++received;
        n = vlink_conn_xfer_read(b, out, sizeof out);
        CHECK(total + n <= sizeof file && !memcmp(file + total, out, n));
        total += n;
        if (i == 1999) {
            ctrl_busy = count;
            file_busy = total;
        }
    }
    CHECK(count == 100 && total == sizeof file && vlink_conn_xfer_eof(b));
    CHECK(ctrl_busy >= 95 && file_busy == sizeof file);
    if (realtime) CHECK(received >= 1500);
    if (count == 100) {
        double delay = p99(lat, count);
        CHECK(delay < 120);
        fprintf(stderr, "lanes realtime=%d busy_ctrl=%d busy_file=%zu ctrl_p99_ms=%.0f datagrams=%d\n",
                realtime, ctrl_busy, file_busy, delay, received);
    }
    while (ab.n) free(ab.q[--ab.n].data);
    while (ba.n) free(ba.q[--ba.n].data);
    vlink_conn_free(a);
    vlink_conn_free(b);
    rng_state = saved;
}

/* Two saturated queues with different packet sizes. Count transmitted wire
 * bytes, not received packets (the simulator may reorder a burst). */
typedef struct lane_meter {
    vlink_conn *peer;
    uint64_t now, rt, bg;
    unsigned refill_rt, refill_bg;
} lane_meter;

static void meter_packet(void *ctx, const uint8_t *pkt, size_t len) {
    lane_meter *m = ctx;
    uint8_t data[1100], lane;
    uint32_t seq;
    CHECK(!vlink_conn_input(m->peer, m->now, pkt, len));
    if (vlink_conn_recv_dgram(m->peer, &lane, &seq, data, sizeof data) > 0) {
        if (lane == VLINK_LANE_REALTIME) {
            m->rt += len;
            ++m->refill_rt;
        } else {
            m->bg += len;
            ++m->refill_bg;
        }
    }
}

static void test_lane_weights(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    uint8_t body[1000] = {0};
    int t = setup_pair(&ab, &ba, &a, &b, 0, 25);
    CHECK(t > 0);
    /* Obtain an RTT sample first. With the initial 1 ms pacing estimate both
     * queues can empty within a tick and the offered load determines the ratio. */
    CHECK(!vlink_conn_queue(a, body, 1));
    for (int i = 0; i < 100; ++i, ++t) {
        ab.now = ba.now = t;
        CHECK(!vlink_conn_flush(a, t, ql_send, &ab));
        CHECK(!vlink_conn_flush(b, t, ql_send, &ba));
        ql_advance(&ab);
        ql_advance(&ba);
    }
    lane_meter m = {b, (uint64_t)t, 0, 0, 8, 8};
    for (int i = 0; i < 500; ++i, ++m.now) {
        for (unsigned j = 0; j < m.refill_rt; ++j)
            CHECK(!vlink_conn_send_dgram(a, VLINK_LANE_REALTIME, 0, 0, m.now, body, 1000));
        for (unsigned j = 0; j < m.refill_bg; ++j)
            CHECK(!vlink_conn_send_dgram(a, VLINK_LANE_TELEMETRY, 0, 0, m.now, body, 500));
        m.refill_rt = m.refill_bg = 0;
        CHECK(!vlink_conn_flush(a, m.now, meter_packet, &m));
    }
    fprintf(stderr, "lanes wire rt=%llu bg=%llu\n", (unsigned long long)m.rt, (unsigned long long)m.bg);
    CHECK(m.bg > 0 && m.rt * 10 >= m.bg * 29 && m.rt * 10 <= m.bg * 31);
    /* A full, single-class queue cannot lock out a newly active class. */
    for (int i = 0; i < 100; ++i, ++m.now)
        CHECK(!vlink_conn_flush(a, m.now, meter_packet, &m));
    for (int i = 0; i < 16; ++i)
        CHECK(!vlink_conn_send_dgram(a, VLINK_LANE_REALTIME, 0, 0, m.now, body, 1000));
    uint64_t before = m.bg;
    CHECK(!vlink_conn_send_dgram(a, VLINK_LANE_TELEMETRY, 0, 0, m.now, body, 500));
    for (int i = 0; i < 100; ++i, ++m.now)
        CHECK(!vlink_conn_flush(a, m.now, meter_packet, &m));
    CHECK(m.bg > before);
    while (ab.n) free(ab.q[--ab.n].data);
    while (ba.n) free(ba.q[--ba.n].data);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_atomic_channel_write(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    static uint8_t fill[VLINK_INITIAL_MAX_DATA];
    CHECK(setup_pair(&ab, &ba, &a, &b, 0, 1) > 0);
    /* The first frame fits, but the second is one byte over budget. */
    CHECK(!vlink_conn_queue(a, fill, sizeof fill - 2011));
    CHECK(vlink_result_from_reason(vlink_conn_queue_channel(a, 1, fill, 2000)) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_conn_queue_channel(a, 1, fill, 1999));
    CHECK(vlink_result_from_reason(vlink_conn_queue(a, fill, 1)) == VLINK_E_WOULD_BLOCK);
    while (ab.n) free(ab.q[--ab.n].data);
    while (ba.n) free(ba.q[--ba.n].data);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_mux_recovery(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    int t = setup_pair(&ab, &ba, &a, &b, 0, 25);
    CHECK(t > 0);
    ab.qcap = 1u << 20;
    vl_mux *x = vl_mux_open(a, 256), *y = vl_mux_open(a, 258);
    vl_mux *rx = vl_mux_open(b, 256), *ry = vl_mux_open(b, 258);
    static uint8_t data[VL_MUX_WINDOW * 2 + 13];
    uint8_t out[2048];
    for (size_t j = 0; j < sizeof data; ++j) data[j] = (uint8_t)(j ^ (j >> 8) ^ (j >> 16));
    /* Drop only the first fragment of x, before y has even been queued. */
    CHECK(!vl_mux_write(x, data, 713, t));
    ab.loss = 1;
    CHECK(!vlink_conn_flush(a, t, ql_send, &ab));
    ab.loss = 0;
    CHECK(!vl_mux_write(x, data + 713, VL_MUX_WINDOW - 713, t));
    CHECK(!vl_mux_write(y, "quick", 5, t));
    vl_mux_finish(y);
    CHECK(!vlink_conn_queue(a, "ctrl", 4));
    size_t sent = VL_MUX_WINDOW, got = 0;
    int ctrl = 0, quick = 0, first = 0;
    for (int step = 1; step < 10000; ++step) {
        ++t;
        ab.now = ba.now = t;
        CHECK(!vlink_conn_flush(a, t, ql_send, &ab));
        CHECK(!vlink_conn_flush(b, t, ql_send, &ba));
        CHECK(vlink_conn_tick(a, t, ql_send, &ab) >= 0);
        CHECK(vlink_conn_tick(b, t, ql_send, &ba) >= 0);
        ql_advance(&ab);
        ql_advance(&ba);
        size_t n = vlink_conn_read(b, out, sizeof out);
        if (n) {
            CHECK(!ctrl && n == 4 && !memcmp(out, "ctrl", 4));
            ctrl = step;
        }
        n = vl_mux_read(ry, out, sizeof out);
        if (n) {
            CHECK(!quick && n == 5 && !memcmp(out, "quick", 5) && vl_mux_eof(ry));
            quick = step;
        }
        while ((n = vl_mux_read(rx, out, sizeof out))) {
            if (!first) first = step;
            CHECK(got + n <= sizeof data && !memcmp(out, data + got, n));
            got += n;
        }
        if (sent < sizeof data) {
            n = sizeof data - sent < 2001 ? sizeof data - sent : 2001;
            const char *err = vl_mux_write(x, data + sent, n, t);
            if (!err) sent += n;
            else CHECK(!strcmp(err, "busy"));
            if (sent == sizeof data) vl_mux_finish(x);
        }
        if (vl_mux_finished(x) && vl_mux_finished(y)) break;
    }
    vlink_stats stats;
    vlink_conn_get_stats(a, &stats);
    fprintf(stderr, "mux gap: ctrl=%d quick=%d repaired=%d bytes=%zu retries=%llu\n",
            ctrl, quick, first, got, (unsigned long long)stats.retransmits);
    CHECK(ctrl && quick && ctrl < first && quick < first && stats.retransmits > 0);
    CHECK(got == sizeof data && vl_mux_eof(rx) && vl_mux_finished(x) && vl_mux_finished(y));
    vlink_stream_stats sx, sy;
    vl_mux_stats(x, t, &sx);
    vl_mux_stats(y, t, &sy);
    CHECK(sx.acked == sizeof data && sx.retransmits == stats.retransmits && !sy.retransmits);
    CHECK(sx.window_blocks && sx.queue_byte_ms && sy.queue_byte_ms > 0);
    /* A lost empty FIN has no bytes to retain and no later traffic to trigger
     * SACK recovery. The timeout probe must preserve its full stream ID. */
    vl_mux *tail = vl_mux_open(a, 260), *rtail = vl_mux_open(b, 260);
    vl_mux_finish(tail);
    ab.loss = 1;
    for (int step = 1; step < 3000 && !vl_mux_finished(tail); ++step) {
        ++t;
        ab.now = ba.now = t;
        if (step == 20) ab.loss = 0;
        CHECK(!vlink_conn_flush(a, t, ql_send, &ab));
        CHECK(!vlink_conn_flush(b, t, ql_send, &ba));
        CHECK(vlink_conn_tick(a, t, ql_send, &ab) >= 0);
        ql_advance(&ab);
        ql_advance(&ba);
    }
    vlink_stats final;
    vlink_conn_get_stats(a, &final);
    CHECK(vl_mux_finished(tail) && vl_mux_eof(rtail) && final.retransmits > stats.retransmits);
    while (ab.n) free(ab.q[--ab.n].data);
    while (ba.n) free(ba.q[--ba.n].data);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_mux_lost_credit(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    int t = setup_pair(&ab, &ba, &a, &b, 0, 10);
    CHECK(t > 0);
    vl_mux *tx = vl_mux_open(a, 16), *rx = vl_mux_open(b, 16);
    static uint8_t data[VL_MUX_WINDOW];
    ab.qcap = 1u << 20;
    CHECK(!vl_mux_write(tx, data, sizeof data, t));
    int restored = 0;
    for (int step = 1; step <= 3000; ++step) {
        ab.now = ba.now = ++t;
        if (step == 1000) {
            CHECK(vl_mux_available(rx) == sizeof data);
            CHECK(vl_mux_read(rx, data, 1) == 1);
            CHECK(vlink_conn_timeout_ms(b, t) == 0);
            ba.loss = 1;
        }
        if (step == 1001) ba.loss = 0;
        CHECK(!vlink_conn_flush(a, t, ql_send, &ab));
        CHECK(!vlink_conn_flush(b, t, ql_send, &ba));
        CHECK(vlink_conn_tick(a, t, ql_send, &ab) >= 0);
        CHECK(vlink_conn_tick(b, t, ql_send, &ba) >= 0);
        ql_advance(&ab);
        ql_advance(&ba);
        if (step >= 1000 && !vl_mux_write(tx, "z", 1, t)) {
            restored = step - 1000;
            CHECK(vl_mux_write(tx, "q", 1, t) != NULL);
            break;
        }
    }
    fprintf(stderr, "mux lost credit: recovered after %d ms\n", restored);
    CHECK(restored >= 100 && restored < 2000);
    while (ab.n) free(ab.q[--ab.n].data);
    while (ba.n) free(ba.q[--ba.n].data);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

static void test_mux_fairness(void) {
    ql ab, ba;
    vlink_conn *a, *b;
    int t = setup_pair(&ab, &ba, &a, &b, 0, 25);
    CHECK(t > 0);
    ab.qcap = ba.qcap = 1u << 20;
    vl_mux *tx[VL_MUX_SLOTS], *rx[VL_MUX_SLOTS];
    static uint8_t block[VL_MUX_WINDOW];
    vlink_stream_stats st;
    for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
        tx[i] = vl_mux_open(a, 16 + i * 2);
        rx[i] = vl_mux_open(b, 16 + i * 2);
        memset(block, (int)i, sizeof block);
        CHECK(!vl_mux_write(tx[i], block, sizeof block, t));
        vl_mux_finish(tx[i]);
    }
    CHECK(!vl_mux_open(a, 32));
    vl_mux_stats(tx[0], t + 7, &st);
    CHECK(st.queue_byte_ms == 7 * sizeof block && !st.sent);
    vl_mux_stats(tx[0], UINT64_MAX, &st);
    CHECK(st.queue_byte_ms == UINT64_MAX);
    uint64_t spread = 0;
    int samples = 0, done = 0;
    t += 7;
    int max_steps = 10000 * (int)(VL_MUX_WINDOW > 65536u ? (VL_MUX_WINDOW / 65536u) : 1u);
    for (int step = 0; step < max_steps && !done; ++step, ++t) {
        ab.now = ba.now = t;
        CHECK(!vlink_conn_flush(a, t, ql_send, &ab));
        CHECK(!vlink_conn_flush(b, t, ql_send, &ba));
        CHECK(vlink_conn_tick(a, t, ql_send, &ab) >= 0);
        CHECK(vlink_conn_tick(b, t, ql_send, &ba) >= 0);
        ql_advance(&ab);
        ql_advance(&ba);
        uint64_t lo = sizeof block, hi = 0;
        done = 1;
        for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
            vl_mux_stats(tx[i], t, &st);
            if (st.sent < lo) lo = st.sent;
            if (st.sent > hi) hi = st.sent;
            if (!vl_mux_finished(tx[i])) done = 0;
        }
        if (hi > 0 && hi < sizeof block) {
            ++samples;
            if (hi - lo > spread) spread = hi - lo;
        }
    }
    fprintf(stderr, "mux fairness: streams=%u samples=%d max spread=%llu bytes\n",
            VL_MUX_SLOTS, samples, (unsigned long long)spread);
    CHECK(done && samples > 10 && spread <= 3 * VLINK_MAX_PACKET);
    for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
        CHECK(vl_mux_eof(rx[i]) && vl_mux_read(rx[i], block, sizeof block) == sizeof block);
        for (size_t j = 0; j < sizeof block; ++j) {
            if (block[j] != i) { CHECK(0); break; }
        }
    }
    while (ab.n) free(ab.q[--ab.n].data);
    while (ba.n) free(ba.q[--ba.n].data);
    vlink_conn_free(a);
    vlink_conn_free(b);
}

/* Three independent encrypted sessions. All outbound packets serialize on
 * one FIFO link; the reverse directions have separate queues. */
typedef struct shared_peer {
    ql down, up;
    vlink_conn *hub, *device;
    double *busy;
    size_t wire;
    struct shared_peer *competitor;
    size_t max_lead;
} shared_peer;

static void shared_send(void *ctx, const uint8_t *pkt, size_t n) {
    shared_peer *p = ctx;
    p->down.busy = *p->busy;
    ql_send(&p->down, pkt, n);
    *p->busy = p->down.busy;
    p->wire += n;
    if (p->competitor && p->wire > p->competitor->wire) {
        size_t lead = p->wire - p->competitor->wire;
        if (lead > p->max_lead) p->max_lead = lead;
    }
}

static int run_shared_link(int fair) {
    static shared_peer p[3];
    vl_egress_peer peers[3];
    vl_mux *tx[3], *rx[3];
    static uint8_t data[VL_MUX_WINDOW];
    unsigned cursor = 0;
    double busy = 0;
    int t = 0, arrived = 0, complete = 0;
    size_t first[2] = {0};
    for (int i = 0; i < 3; ++i) {
        t = setup_pair(&p[i].down, &p[i].up, &p[i].hub, &p[i].device, 0, 25);
        CHECK(t > 0);
        p[i].down.qcap = 1u << 20;
        p[i].busy = &busy;
        p[i].wire = 0;
        p[i].competitor = i < 2 ? &p[1 - i] : NULL;
        p[i].max_lead = 0;
        peers[i] = (vl_egress_peer){p[i].hub, &p[i]};
    }
    /* Device 0 opens twice as many streams as device 1. Device 2 is last
     * in table order, with just one interactive command. */
    for (int i = 0; i < 3; ++i) {
        int k = i / 2;
        tx[i] = vl_mux_open(p[k].hub, 16 + 2 * i);
        rx[i] = vl_mux_open(p[k].device, 16 + 2 * i);
        memset(data, i + 1, sizeof data);
        CHECK(!vl_mux_write(tx[i], data, sizeof data, t));
        vl_mux_finish(tx[i]);
    }
    CHECK(!vlink_conn_queue(p[2].hub, "ctrl", 4));
    for (int step = 1; step < 5000 && !complete; ++step) {
        ++t;
        for (int i = 0; i < 3; ++i) p[i].down.now = p[i].up.now = t;
        if (fair) CHECK(!vl_egress_flush(peers, 3, &cursor, t, shared_send));
        else for (int i = 0; i < 3; ++i) CHECK(!vlink_conn_flush(p[i].hub, t, shared_send, &p[i]));
        if (step == 1) {
            first[0] = p[0].wire;
            first[1] = p[1].wire;
            /* Both congestion windows start equal. After this burst different
             * ACK arrival times can make only one connection eligible. */
            p[0].competitor = p[1].competitor = NULL;
        }
        for (int i = 0; i < 3; ++i) {
            CHECK(vlink_conn_tick(p[i].hub, t, shared_send, &p[i]) >= 0);
            CHECK(!vlink_conn_flush(p[i].device, t, ql_send, &p[i].up));
            CHECK(vlink_conn_tick(p[i].device, t, ql_send, &p[i].up) >= 0);
            ql_advance(&p[i].down);
            ql_advance(&p[i].up);
        }
        if (vlink_conn_read(p[2].device, data, sizeof data)) {
            CHECK(!arrived && !memcmp(data, "ctrl", 4));
            arrived = step;
        }
        complete = arrived && vl_mux_finished(tx[0]) && vl_mux_finished(tx[1]) && vl_mux_finished(tx[2]);
    }
    size_t lead = p[0].max_lead > p[1].max_lead ? p[0].max_lead : p[1].max_lead;
    fprintf(stderr, "shared fair=%d control=%d ms first flush=%zu/%zu B peak lead=%zu B\n",
            fair, arrived, first[0], first[1], lead);
    if (fair) CHECK(lead <= 3 * VLINK_MAX_PACKET);
    CHECK(complete && first[0] && first[1]);
    for (int i = 0; i < 3; ++i) {
        CHECK(vl_mux_eof(rx[i]) && vl_mux_read(rx[i], data, sizeof data) == sizeof data);
        for (size_t j = 0; j < sizeof data; ++j) {
            if (data[j] != i + 1) { CHECK(0); break; }
        }
    }
    for (int i = 0; i < 3; ++i) {
        while (p[i].down.n) free(p[i].down.q[--p[i].down.n].data);
        while (p[i].up.n) free(p[i].up.q[--p[i].up.n].data);
        vlink_conn_free(p[i].hub);
        vlink_conn_free(p[i].device);
    }
    return arrived;
}

void test_flow(void) {
    static uint8_t priv_a[32], priv_b[32], psk[32];
    ql ab, ba;
    vlink_conn *a, *b;
    int t;
    size_t sent = 0;

    memset(priv_a, 1, sizeof priv_a);
    memset(priv_b, 2, sizeof priv_b);
    memset(psk, 0x42, sizeof psk);
    memset(&ab, 0, sizeof ab);
    memset(&ba, 0, sizeof ba);
    ab.delay = ba.delay = 25;
    a = vlink_conn_new_secure(VLINK_ROLE_DIALER, 1, 2, 1200, priv_a, psk, 0x02, "a", rng, NULL);
    b = vlink_conn_new_secure(VLINK_ROLE_ACCEPTOR, 2, 1, 1200, priv_b, psk, 0x02, "b", rng, NULL);
    ab.to = b;
    ba.to = a;
    vlink_conn_begin_handshake(a);
    for (t = 0; t < 3000; t++) {
        ab.now = ba.now = (double)t;
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        if (vlink_conn_state(a) == VLINK_CONN_OPEN && vlink_conn_state(b) == VLINK_CONN_OPEN) break;
    }
    CHECK(vlink_conn_state(a) == VLINK_CONN_OPEN);
    CHECK(vlink_conn_xfer_open(a) == NULL);
    {
        static uint8_t bulk[200000];
        memset(bulk, 0x5a, sizeof bulk);
        CHECK(vlink_conn_xfer_write(a, bulk, sizeof bulk) == NULL);
    }
    CHECK(vlink_conn_xfer_finish(a) == NULL);

    for (; t < 9000; t++) {
        ab.now = ba.now = (double)t;
        vlink_conn_flush(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_flush(b, (uint64_t)t, ql_send, &ba);
        vlink_conn_tick(a, (uint64_t)t, ql_send, &ab);
        vlink_conn_tick(b, (uint64_t)t, ql_send, &ba);
        ql_advance(&ab);
        ql_advance(&ba);
        {
            uint8_t out[256];
            sent += vlink_conn_xfer_read(b, out, sizeof out);
        }
    }
    CHECK_EQ_U64(sent, 200000);
    vlink_conn_free(a);
    vlink_conn_free(b);
    test_t2_control();
    test_t2_pointer();
    test_t4_file_control();
    test_t4_redundant();
    test_t2_audio();
    test_t4_failover();
    /* 20 MB over a 50 ms / 1% link: regression test for the two long-transfer
     * bugs (packet size ignored the AEAD tag; MAX_STREAM_DATA was single-shot
     * and one lost credit frame deadlocked the sender). */
    test_large_lossy();
    test_long_lowrate();
    test_xfer_reopen();
    test_xfer_reopen_single_frame_fin();
    test_carrier_policy();
    test_lost_fin(0);
    test_lost_fin(1); /* No earlier data ACK or RTT sample to start the RTO. */
    test_lane_contention(0);
    test_lane_contention(1);
    test_lane_weights();
    test_atomic_channel_write();
    test_mux_recovery();
    test_mux_lost_credit();
    test_mux_fairness();
    int sequential = run_shared_link(0);
    int fair = run_shared_link(1);
    CHECK(fair > 0 && fair < sequential && fair < 45);
}
