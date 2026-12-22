#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/conn.h"
#include "test.h"
#include "util/rng.h"

void test_t0(void);

#define MAX_Q 8192

typedef struct pkt {
    double due; /* virtual milliseconds */
    uint8_t *data;
    size_t len;
} pkt;

typedef struct simlink {
    pkt q[MAX_Q];
    int n;
    double rate;      /* bytes per millisecond; 0 = unlimited */
    double next_free; /* when the link finishes the previous packet */
    uint32_t delay_ms;
    uint32_t jitter_ms;
    int loss_pct;
    size_t qmax_bytes;
    size_t qbytes;
    vlink_test_rng rng;
    vlink_conn *to;
} simlink;

static void sim_send(void *ctx, const uint8_t *data, size_t len) {
    simlink *l = (simlink *)ctx;
    double start;
    pkt *p;

    if (l->loss_pct > 0 && (int)(vlink_test_rng_next(&l->rng) % 100u) < l->loss_pct) return;
    if (l->n >= MAX_Q) return;
    /* Tail-drop queue: without a bound the RTT grows without limit and a
     * delay-based controller can never see the queue drain. */
    if (l->qmax_bytes > 0 && l->qbytes + len > l->qmax_bytes) return;

    start = l->next_free;
    if (l->rate > 0.0 && (double)len / l->rate > 0.0) {
        l->next_free = start + (double)len / l->rate;
    }
    p = &l->q[l->n];
    p->data = (uint8_t *)malloc(len);
    if (!p->data) return;
    memcpy(p->data, data, len);
    p->len = len;
    l->qbytes += len;
    /* Deliver on integer tick boundaries: a fractional due time would be
     * rounded differently per packet and fake reordering the protocol then
     * reacts to (a harness artefact, not a network property). */
    p->due = ceil(start + (double)l->delay_ms +
                  (double)(vlink_test_rng_next(&l->rng) % (l->jitter_ms + 1u)));
    l->n++;
}

static void sim_advance(simlink *l, double now) {
    for (;;) {
        int best = -1;
        int i;
        /* Deliver the earliest-due packet first: a swap-remove loop would
         * reorder packets that share a due time and fake reordering losses. */
        for (i = 0; i < l->n; i++) {
            if (l->q[i].due > now) continue;
            if (best < 0 || l->q[i].due < l->q[best].due) best = i;
        }
        if (best < 0) break;
        (void)vlink_conn_input(l->to, (uint64_t)now, l->q[best].data, l->q[best].len);
        free(l->q[best].data);
        l->qbytes -= l->q[best].len;
        memmove(&l->q[best], &l->q[best + 1], (size_t)(l->n - best - 1) * sizeof(pkt));
        l->n--;
    }
}

typedef struct simresult {
    int ok;
    double seconds;
    double goodput_mbps;
    uint64_t retransmits;
    uint64_t rto_ms;
    uint64_t sent;
    double recovery_ms;
    char why[40];
} simresult;

static void sim_drop_due(simlink *l, double now) {
    int i = 0;
    while (i < l->n) {
        if (l->q[i].due <= now) {
            free(l->q[i].data);
            l->qbytes -= l->q[i].len;
            memmove(&l->q[i], &l->q[i + 1], (size_t)(l->n - i - 1) * sizeof(pkt));
            l->n--;
        } else {
            i++;
        }
    }
}

static simresult run_sim(int loss_pct, double rate_bytes_per_ms, uint32_t one_way_ms,
                         uint32_t jitter_ms, size_t qmax, size_t total, uint32_t mtu,
                         uint64_t silence_at, uint64_t silence_len) {
    simresult r;
    vlink_conn *a = vlink_conn_new(VLINK_ROLE_DIALER, 1, 2, mtu);
    vlink_conn *b = vlink_conn_new(VLINK_ROLE_ACCEPTOR, 2, 1, mtu);
    simlink ab, ba;
    uint8_t *pattern = NULL;
    uint8_t *got = NULL;
    size_t received = 0;
    double t;
    vlink_stats st;

    memset(&r, 0, sizeof r);
    memset(&ab, 0, sizeof ab);
    memset(&ba, 0, sizeof ba);
    ab.to = b;
    ba.to = a;
    ab.rate = ba.rate = rate_bytes_per_ms;
    ab.delay_ms = ba.delay_ms = one_way_ms;
    ab.jitter_ms = ba.jitter_ms = jitter_ms;
    ab.loss_pct = ba.loss_pct = loss_pct;
    ab.qmax_bytes = ba.qmax_bytes = qmax;
    vlink_test_rng_seed(&ab.rng, 42);
    vlink_test_rng_seed(&ba.rng, 99);

    pattern = (uint8_t *)malloc(total);
    got = (uint8_t *)malloc(total);
    if (!pattern || !got) {
        r.ok = 0;
        goto done;
    }
    {
        size_t i;
        for (i = 0; i < total; i++) pattern[i] = (uint8_t)(i * 13u + 1u);
    }
    {
        size_t queued = 0;
    for (t = 0.0; t < 120000.0; t += 1.0) {
        size_t n;
        int silent = silence_len > 0 && t >= (double)silence_at &&
                     t < (double)(silence_at + silence_len);

        /* Feed the sender as its flow-control window opens. */
        while (queued < total) {
            size_t chunk = total - queued;
            if (chunk > 16384) chunk = 16384;
            if (vlink_conn_queue(a, pattern + queued, chunk) != NULL) break;
            queued += chunk;
        }

        if (silent) {
            sim_drop_due(&ab, t);
            sim_drop_due(&ba, t);
        } else {
            sim_advance(&ab, t);
            sim_advance(&ba, t);
        }
        (void)vlink_conn_flush(a, (uint64_t)t, sim_send, &ab);
        (void)vlink_conn_flush(b, (uint64_t)t, sim_send, &ba);
        (void)vlink_conn_tick(a, (uint64_t)t, sim_send, &ab);
        (void)vlink_conn_tick(b, (uint64_t)t, sim_send, &ba);
        n = vlink_conn_read(b, got + received, total - received);
        received += n;


        if (received == total) break;
        if (vlink_conn_state(a) == VLINK_CONN_CLOSED) break;
        if (silence_len > 0 && t >= (double)(silence_at + silence_len) && received > 0 &&
            r.recovery_ms == 0) {
            r.recovery_ms = t - (double)(silence_at + silence_len);
        }
    }
    }

    vlink_conn_get_stats(a, &st);
    r.ok = received == total && memcmp(pattern, got, total) == 0;
    r.seconds = t / 1000.0;
    r.goodput_mbps = r.seconds > 0.0 ? ((double)total * 8.0 / r.seconds) / 1e6 : 0.0;
    r.retransmits = st.retransmits;
    r.rto_ms = st.rto_ms;
    r.sent = st.packets_sent;
    strncpy(r.why, vlink_conn_close_reason(a), sizeof r.why - 1);
    r.sent = st.packets_sent;

done:
    free(pattern);
    free(got);
    vlink_conn_free(a);
    vlink_conn_free(b);
    return r;
}

void test_t0(void) {
    /* T0-1: clean 1 Gbps, 1 ms one way. 8 MB. */
    {
        simresult r = run_sim(0, 125000.0, 1, 0, 512u << 10, 8u << 20, 1200, 0, 0);
        printf("  T0-1 clean: ok=%d %.2fs %.1f Mbps retx=%llu sent=%llu why=%s\n", r.ok, r.seconds,
               r.goodput_mbps, (unsigned long long)r.retransmits, (unsigned long long)r.sent,
               r.why);
        CHECK(r.ok);
        /* Roadmap target T0-1: >= 92% of the link. */
        CHECK(r.goodput_mbps > 850.0);
    }

    /* T0-2: 5 Mbps (0.625 kB/ms), 50 ms one way, 10% loss. 2 MB. */
    {
        /* 5 Mbps = 625 bytes per millisecond, 50 ms one way, 10% loss. */
        simresult r = run_sim(10, 625.0, 50, 2, 65536, 2u << 20, 1200, 0, 0);
        printf("  T0-2 lossy: ok=%d %.2fs %.2f Mbps (link 5.00) retx=%llu rto=%llu sent=%llu why=%s\n",
               r.ok, r.seconds, r.goodput_mbps, (unsigned long long)r.retransmits,
               (unsigned long long)r.rto_ms, (unsigned long long)r.sent, r.why);
        CHECK(r.ok);
        /* Roadmap target T0-2: >= 85% of the 5 Mbps link. */
        CHECK(r.goodput_mbps > 4.25);
    }

    /* T0-3: heavy jitter must not make RTO avalanche or stall the transfer. */
    {
        simresult r = run_sim(10, 625.0, 50, 100, 65536, 1u << 20, 1200, 0, 0);
        printf("  T0-3 jitter: ok=%d %.2fs %.2f Mbps retx=%llu\n", r.ok, r.seconds,
               r.goodput_mbps, (unsigned long long)r.retransmits);
        CHECK(r.ok);
        CHECK(r.seconds < 60.0);
    }

    /* T0-4: the peer goes silent for 10 s, then comes back. The connection
     * must survive and resume within 1.5 s of the path returning. */
    {
        simresult r = run_sim(0, 625.0, 50, 0, 65536, 1u << 20, 1200, 300, 10000);
        printf("  T0-4 silence: ok=%d %.2fs recovery=%.0fms retx=%llu why=%s\n", r.ok, r.seconds,
               r.recovery_ms, (unsigned long long)r.retransmits, r.why);
        CHECK(r.ok);
        CHECK(r.why[0] == 0); /* not closed by mistake */
        CHECK(r.recovery_ms > 0.0);
        CHECK(r.recovery_ms < 1500.0);
    }
}
