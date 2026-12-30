#include "core/conn.h"
#include "vlink/vlink.h"

#include "crypto/noise.h"
#include "monocypher.h"
#include "path/policy.h"
#include <stdio.h>
#include <stdio.h>

#define MAX_DGRAM 16
#define DGRAM_MAX 1100

enum send_class { SEND_CTRL, SEND_RT, SEND_FILE, SEND_BG, SEND_MUX,
                  SEND_COUNT = SEND_MUX + VL_MUX_SLOTS };

/* Arbitrary-width bitset for scheduler ready/credit masks (removes 32-bit slot ceiling). */
#define VL_BITS_WORDS(n) (((n) + 63u) / 64u)
static inline void vl_bit_set(uint64_t *w, unsigned i) { w[i >> 6] |= UINT64_C(1) << (i & 63u); }
static inline int vl_bit_get(const uint64_t *w, unsigned i) {
    return (w[i >> 6] & (UINT64_C(1) << (i & 63u))) != 0;
}
static inline int vl_bit_any(const uint64_t *w, unsigned nwords) {
    for (unsigned i = 0; i < nwords; ++i)
        if (w[i]) return 1;
    return 0;
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/cc.h"
#include "core/pacer.h"
#include "util/buf.h"
#include "util/varint.h"
#include "wire/frame.h"
#include "wire/packet.h"

#define MAX_INFLIGHT 4096
#define MAX_OOO 1024
#define OOO_RUN_MAX 16384u
#define RTO_INIT 500u
#define RTO_MIN 100u
#define RTO_MAX 3000u
#define MAX_BACKOFF 6

static int conn_reliable(const vlink_conn *c);
#define SND_CAP (8u << 20)
#define ACK_BITMAP 4096u
/* Transfer-stream receive window autotuning (Linux-style): the application
 * draining half the window within one advertisement means the window is not
 * the limiter, so double it. Bounded so a stalled reader cannot grow memory. */
#define VLINK_XFER_WINDOW_MIN (256u << 10)
#define VLINK_XFER_WINDOW_MAX (8u << 20)
/* Replay window per path, in packets. 64 was far too small: a 1 MiB congestion
 * window is ~1000 packets, so ordinary reordering (and any control traffic that
 * advances the packet number) pushed legitimate frames outside the window and
 * they were dropped whole. */
#define REPLAY_WORDS 16u /* 16 * 64 = 1024 packets */
#define ACK_WORDS (ACK_BITMAP / 64u)
#define PN_TIME_SLOTS 4096u
#define PN_TIME_MASK (PN_TIME_SLOTS - 1u)

typedef struct ooo_seg {
    uint64_t off;
    size_t len;
    uint8_t sid;
    uint8_t fin;
    uint8_t *data;
} ooo_seg;

static int xrbuf_reserve(vlink_conn *c, size_t extra);
static uint64_t pto_interval(const vlink_conn *c);

typedef struct inflight_ent {
    uint32_t pn;
    uint32_t orig_pn;
    uint32_t copy_pn;
    uint64_t first_sent_ms;
    uint64_t off;
    uint32_t len;
    uint32_t sid; /* 4 = control, 8 = transfer, >=16 = virtual stream */
    uint8_t fin;
    uint8_t acked;
    uint8_t retx_cnt;
    uint8_t lost_marked;
    uint8_t path; /* path index this packet went out on */
    uint64_t sent_ms;
} inflight_ent;

_Static_assert(VL_MUX_INITIAL_WINDOW >= 8u && (VL_MUX_INITIAL_WINDOW & (VL_MUX_INITIAL_WINDOW - 1u)) == 0,
               "initial window must be power of 2 >= 8");
_Static_assert((VL_MUX_MAX_WINDOW & (VL_MUX_MAX_WINDOW - 1u)) == 0 && VL_MUX_MAX_WINDOW >= VL_MUX_INITIAL_WINDOW,
               "max window must be power of 2 >= initial window");

struct vl_mux {
    uint32_t sid;
    vlink_conn *owner;
    uint8_t *tx;
    uint32_t tx_cap;       /* power-of-2 ring size: 0 -> 64 KiB -> ... -> VL_MUX_MAX_WINDOW */
    uint64_t peer_max;     /* absolute MAX_STREAM_DATA granted by peer (starts at 64 KiB) */
    uint64_t written, sent, acked, peer_read;
    uint64_t queue_at, queue_byte_ms, window_blocks, retries;
    int finishing, fin_sent, fin_acked;
    uint8_t *rx_data;
    uint8_t *rx_present;   /* rx_cap / 8 bytes */
    uint32_t rx_cap;       /* current receive ring & advertised window (starts at 64 KiB) */
    uint32_t rx_max_win;   /* per-stream ceiling (default VL_MUX_MAX_WINDOW) */
    uint64_t rx_epoch_bytes; /* bytes consumed in current RTT auto-tune window */
    uint64_t rx_epoch_ms;    /* timestamp when current auto-tune epoch started */
    uint64_t consumed, contiguous, highest;
    uint64_t advertised_max; /* highest absolute MAX_STREAM_DATA advertised to peer */
    uint64_t credit_retry;
    uint32_t credit_pn;
    int final_known;
    uint8_t weight; /* DRR scheduler weight 1..8 (default 1) */
};

struct vlink_conn {
    vl_mux mux[VL_MUX_SLOTS];
    uint32_t mux_last[2];
    int role;
    int state;
    uint64_t local_cid;
    uint64_t peer_cid;
    uint32_t mtu;

    /* send side */
    uint8_t *sbuf;
    size_t slen; /* bytes queued, sbuf[0] is stream offset sbase */
    size_t scap;
    uint64_t sbase;
    uint64_t snd_nxt;
    uint64_t snd_max;
    uint64_t fin_off;
    int fin_queued;
    int fin_sent;
    int connect_pending;
    int peer_cid_known;
    uint8_t *hello;
    size_t hello_len;
    uint64_t connect_next_ms;
    int connect_retries;
    uint16_t close_code;
    uint64_t last_recv_ms;
    /* Replay windows, one per path: a slow path must not be dropped because
     * another path advanced the window (docs/03 §5.1). */
    uint64_t rx_window[4][REPLAY_WORDS];
    uint32_t rx_largest[4];
    int rx_have[4];

    /* Noise handshake (M1). hs_active is false for the plaintext test engine. */
    int hs_active;
    /* Every segment of the finished transfer is acknowledged: stop
     * retransmitting it, so no late duplicate reaches the receiver. */
    int xfer_fin_done;
    /* Reliable carrier (docs/08 §4): the pipe cannot lose packets, so every
     * "loss" this layer detects is a misdetection (measured: 25/25 spurious on
     * a WAN path). Retransmissions stay — they cover receiver-side drops — but
     * they must not be treated as a congestion signal, or the window collapses
     * to a few packets and the pacer throttles to cwnd/srtt. */
    int reliable;
    int reliable_path; /* path index the reliability applies to; -1 = whole conn */
    /* Transfer-stream flow-control window. 1 MiB suits a lossy UDP path; a
     * reliable carrier with a high RTT needs more, or throughput is capped at
     * window/RTT (measured: 1 MiB / 1.2 s = 0.87 MB/s on a WAN path). */
    uint32_t xfer_window;
    uint64_t xfer_win_at; /* xfer_read when the window was last decided */
    /* How often the pacer held data back: if this dominates, the pacer (not the
     * congestion window) is what limits throughput. */
    uint64_t pacer_blocked;
    int hs_started;
    int hs_done;
    int defer_finish;
    int hs_failed;
    vnoise_hs hs;
    vnoise_cipher send_c;
    vnoise_cipher recv_c;
    uint8_t hs_mode;
    uint8_t *hs_last;
    size_t hs_last_len;
    uint64_t hs_next_ms;
    uint64_t hs_deadline;
    int hs_tries;
    int hs_last_step;
    int hs_wiped;
    uint8_t hs_hash[64];
    uint8_t peer_static[32];
    int have_peer_static;
    uint32_t rx_auth_fail;
    uint64_t last_ack_ms;
    uint64_t pto_at;
    int pto_count;

    /* Transfer stream (id 8): one "stream as request" transfer at a time. */
    int xfer_active;
    uint8_t *xsbuf;
    size_t xslen, xscap;
    uint64_t xsbase, xsnd_nxt, xsnd_max;
    uint64_t xfin_off;
    int xfin_queued, xfin_sent, xfin_acked;
    int max_stream_pending;
    uint64_t max_stream_value;

    /* Paths: id 0 is the initial one; extra ids come from holepunch/relay. */
    uint32_t path_ids[4];
    int npaths;
    int active_path;
    int tx_path;
    uint32_t path_srtt[4];
    vlink_activity activity;
    unsigned network;
    vlink_path_quality quality[4];
    uint64_t measured[4], probe_due[4], resume_until, switch_after, challenge_seq;
    uint64_t route_grace;
    unsigned measuring, missed[4], better[4];
    /* Carrier policy: per-path counters for the current window. */
    uint32_t win_sent[4], win_lost[4], win_acked[4];
    uint64_t dbg_marked; /* cumulative losses marked by RACK (diagnostics) */
    uint64_t win_at;
    uint64_t path_backoff_until[4]; /* do not switch back before this */
    uint32_t path_backoff_ms[4];
    uint64_t path_ok_at[4]; /* last time the path answered a probe */
    uint8_t path_probe_ok_streak[4];
    uint8_t path_healthy_wins[4];
    int path_validated[4];
    uint64_t path_challenge[4];
    uint64_t path_probe_at[4];
    uint64_t path_last_fail[4];
    char policy_reason[256];
    int path_probe_tries[4];
    int path_add_pending;
    uint32_t path_add_id;
    int last_rx_path;
    int last_rx_ok;
    uint32_t path_unknown;
    unsigned probe_pending;
    unsigned resp_pending;
    uint64_t resp_data[4];
    int tcp_resp_pending;
    uint64_t tcp_resp_data;
    uint8_t *xrbuf;
    size_t xrlen, xrcap;
    uint64_t xrcv_next, xrcv_max;
    int xfin_recv;
    uint64_t xfin_count;
    int xfin_recv_known;
    uint64_t xfin_recv_off;

    struct dgram_ent {
        uint8_t lane;
        uint32_t seq;
        uint16_t ttl;
        uint64_t enq_ms;
        uint64_t key;
        uint8_t *data;
        size_t len;
    } txd[MAX_DGRAM], rxd[MAX_DGRAM];
    int ntxd, nrxd;
    uint32_t dseq[3];
    uint32_t rlast[3];
    int rhave[3];
    uint8_t s_priv[32];
    uint8_t psk[32];
    char name[64];
    size_t tag_len;
    vlink_conn_rand_fn rng;
    void *rng_ctx;
    /* Grown on demand: a short session must not pay for a 4096-entry table
     * (~160 KB), and a high-BDP path still gets the full window. */
    inflight_ent *inflight;
    int ninflight_cap;
    int ninflight;
    uint32_t next_pn;
    uint32_t dup_acks;
    int retx_pending;
    uint8_t retx_sid;
    unsigned send_cursor;
    int64_t send_credit[SEND_COUNT];
    uint32_t egress_debt;
    int redundant;
    int redundant_path;
    int dup_ok;
    uint64_t last_send_ms;
    int ping_pending;
    uint64_t retx_off;
    uint32_t retx_len;
    int retx_fin;

    /* receive side */
    uint64_t rcv_next;
    uint64_t rcv_max;
    uint32_t conn_win;       /* dynamic connection flow-control window: 1 MiB -> ... -> max_conn_win */
    uint32_t max_stream_win; /* negotiated per-stream BDP ceiling (64 KiB legacy compat .. VL_MUX_MAX_WINDOW) */
    uint32_t max_conn_win;   /* negotiated connection window ceiling (1 MiB legacy compat .. VLINK_MAX_CONN_WINDOW) */
    size_t mux_mem_cap;      /* per-connection mux memory ceiling (default 16 MiB; 512 KiB in low-memory profile) */
    uint32_t max_data_pn;
    uint64_t max_data_retry;
    size_t mux_mem_used; /* total allocated bytes across all mux tx + rx buffers (bounded by VLINK_CONN_MUX_MEM_CAP) */
    uint64_t last_now_ms; /* latest monotonic timestamp seen by conn (for RTT-gated BDP auto-tuning) */
    uint64_t credit_at;   /* last periodic MAX_DATA re-advertisement */
    uint64_t credit_at_x; /* last periodic MAX_STREAM_DATA re-advertisement */
    uint64_t ctrl_read; /* bytes the app drained from stream 4 */
    uint64_t xfer_read; /* bytes the app drained from stream 8 */
    uint8_t *rbuf;
    size_t rlen;
    size_t rcap;
    ooo_seg ooo[MAX_OOO];
    int nooo;
    int fin_recv;
    uint64_t fin_recv_off;
    int blocked;
    uint64_t max_data_sent;
    int have_pn;
    uint32_t largest_pn;
    uint64_t ack_bits[ACK_WORDS];
    int have_peer_ack;
    uint32_t peer_ack_largest;
    int ack_pending;
    int max_data_pending;
    uint64_t max_data_value;
    uint64_t max_data_next_ms;

    /* timers */
    uint32_t srtt;
    uint32_t latest_rtt;
    uint32_t rttvar;
    uint32_t rto;
    int backoff;
    uint32_t pkt_thresh;
    uint32_t ctrl_pkt_thresh;
    uint32_t time_thresh_num; /* numerator over 8; RFC 9002 default is 9 (9/8) */
    uint32_t clean_acks;

    uint64_t pn_time[PN_TIME_SLOTS];
    uint8_t pn_time_ok[PN_TIME_SLOTS];

    vlink_cc cc;
    vlink_pacer pacer;
    vbuf tx;
    vbuf fx;

    int close_pending;
    char close_reason[40];

    uint64_t bytes_sent, bytes_received, pkts_sent, pkts_recv, retransmits, lost;
    uint64_t fast_retx, rto_retx, spurious_retx;
};


static const char *k_closed = "closed";
static const char *k_timeout = "timeout";
static const char *k_busy = "busy";

/* ---- send buffer ---- */

static int sbuf_reserve(vlink_conn *c, size_t extra) {
    size_t need = c->slen + extra;
    size_t cap;
    uint8_t *p;

    if (need <= c->scap) return 0;
    cap = c->scap ? c->scap : 4096;
    while (cap < need) {
        if (cap > SND_CAP) return -1;
        cap *= 2;
    }
    if (cap > SND_CAP) cap = SND_CAP;
    if (cap < need) return -1;
    p = (uint8_t *)realloc(c->sbuf, cap);
    if (!p) return -1;
    c->sbuf = p;
    c->scap = cap;
    return 0;
}

static void xbuf_consume(vlink_conn *c, uint64_t new_base) {
    uint64_t delta;
    if (new_base <= c->xsbase) return;
    delta = new_base - c->xsbase;
    if (delta >= c->xslen) {
        c->xsbase += c->xslen;
        c->xslen = 0;
        return;
    }
    memmove(c->xsbuf, c->xsbuf + delta, (size_t)(c->xslen - delta));
    c->xsbase += delta;
    c->xslen -= delta;
}

static const uint8_t *sbuf_at(const vlink_conn *c, uint64_t off) {
    uint64_t rel;
    if (off < c->sbase) return NULL;
    rel = off - c->sbase;
    if (rel >= c->slen) return NULL;
    return c->sbuf + rel;
}

static void sbuf_consume(vlink_conn *c, uint64_t new_base) {
    uint64_t delta;
    if (new_base <= c->sbase) return;
    delta = new_base - c->sbase;
    if (delta >= c->slen) {
        c->slen = 0;
    } else {
        memmove(c->sbuf, c->sbuf + delta, c->slen - (size_t)delta);
        c->slen -= (size_t)delta;
    }
    c->sbase = new_base;
}

static uint64_t queued_end(const vlink_conn *c) { return c->sbase + c->slen; }

/* A local close suppresses the ordinary ACK path. Give the peer's last
 * control frame an ACK before the application releases its lease. */
int vl_conn_control_drained(const vlink_conn *c) { return !c->slen && !c->ack_pending; }

static const uint8_t *sbuf_at_x(const vlink_conn *c, uint64_t off) {
    if (!c->xsbuf) return NULL;
    if (off < c->xsbase || off >= c->xsbase + c->xslen) return NULL;
    return c->xsbuf + (off - c->xsbase);
}

static uint64_t queued_end_x(const vlink_conn *c) { return c->xsbase + c->xslen; }

static int xbuf_reserve(vlink_conn *c, size_t want) {
    size_t need = c->xslen + want;
    size_t cap;
    uint8_t *p;

    if (need <= c->xscap) return 0;
    cap = c->xscap ? c->xscap : 4096;
    while (cap < need) {
        if (cap > SND_CAP) return -1;
        cap *= 2;
    }
    if (cap < need) return -1;
    p = (uint8_t *)realloc(c->xsbuf, cap);
    if (!p) return -1;
    c->xsbuf = p;
    c->xscap = cap;
    return 0;
}

static const char *xfer_write(vlink_conn *c, const void *buf, size_t len) {
    if (!c->xfer_active) return "bad-request";
    if (c->xsbase + c->xslen + len > c->xsnd_max) return "busy";
    if (xbuf_reserve(c, len) != 0) return "busy";
    memcpy(c->xsbuf + c->xslen, buf, len);
    c->xslen += len;
    return NULL;
}

/* ---- ACK state ---- */

/* SACK bitmap: bit i means pn == largest-1-i was received. 4096 bits (512 B)
 * cover a full cwnd's worth of packets, which is what arrives between two
 * ACKs once the window grows; a 64-bit map silently lost the tail of a burst
 * and made the sender retransmit packets the peer had already taken. */
static void ack_shift(vlink_conn *c, uint32_t n) {
    uint32_t w;
    uint32_t b;
    int i;

    if (n >= ACK_BITMAP) {
        memset(c->ack_bits, 0, sizeof c->ack_bits);
        return;
    }
    w = n / 64u;
    b = n % 64u;
    for (i = (int)ACK_WORDS - 1; i >= 0; i--) {
        uint64_t v = 0;
        if ((uint32_t)i >= w) v |= c->ack_bits[i - w] << b;
        if (b != 0 && (uint32_t)i > w) v |= c->ack_bits[i - w - 1] >> (64u - b);
        c->ack_bits[i] = v;
    }
}

static void ack_put(vlink_conn *c, uint32_t i) {
    if (i >= ACK_BITMAP) return;
    c->ack_bits[i / 64u] |= (UINT64_C(1) << (i % 64u));
}

static int ack_get(const vlink_conn *c, uint32_t i) {
    if (i >= ACK_BITMAP) return 0;
    return (int)((c->ack_bits[i / 64u] >> (i % 64u)) & 1u);
}

static void ack_insert(vlink_conn *c, uint32_t pn) {
    if (!c->have_pn) {
        c->have_pn = 1;
        c->largest_pn = pn;
        memset(c->ack_bits, 0, sizeof c->ack_bits);
        return;
    }
    if (pn == c->largest_pn) return;
    if (pn < c->largest_pn) {
        uint32_t d = c->largest_pn - pn;
        if (d <= ACK_BITMAP) ack_put(c, d - 1);
        return;
    }
    {
        uint32_t shift = pn - c->largest_pn;
        ack_shift(c, shift);
        if (shift >= 1) ack_put(c, shift - 1);
        c->largest_pn = pn;
    }
}

static size_t build_ack_ranges(const vlink_conn *c, vlink_ack_range *out, size_t cap) {
    uint64_t high[64];
    uint64_t low[64];
    size_t runs = 0;
    uint32_t i;

    high[0] = c->largest_pn;
    low[0] = c->largest_pn;
    runs = 1;

    for (i = 0; i < ACK_BITMAP; i++) {
        uint32_t pn;
        if (!ack_get(c, i)) continue;
        pn = c->largest_pn - 1 - i;
        if (pn + 1 == low[runs - 1]) {
            low[runs - 1] = pn;
        } else {
            if (runs >= cap || runs >= 64) break;
            high[runs] = pn;
            low[runs] = pn;
            runs++;
        }
    }

    for (i = 0; i < runs; i++) {
        out[i].len = high[i] - low[i];
        out[i].gap = i == 0 ? 0 : low[i - 1] - high[i] - 1;
    }
    return runs;
}

/* ---- receive buffer ---- */

static int rbuf_reserve(vlink_conn *c, size_t extra) {
    size_t need = c->rlen + extra;
    size_t cap;
    uint8_t *p;

    if (need <= c->rcap) return 0;
    cap = c->rcap ? c->rcap : 4096;
    while (cap < need) cap *= 2;
    p = (uint8_t *)realloc(c->rbuf, cap);
    if (!p) return -1;
    c->rbuf = p;
    c->rcap = cap;
    return 0;
}

static int ooo_add(vlink_conn *c, uint8_t sid, uint64_t off, int fin, const uint8_t *data,
                   size_t len) {
    int i;
    ooo_seg *tail = NULL, *head = NULL;
    for (i = 0; i < c->nooo; i++) {
        ooo_seg *s = &c->ooo[i];
        if (s->sid != sid) continue;
        if (off >= s->off && off - s->off <= s->len && len <= s->len - (off - s->off) &&
            (!fin || off - s->off + len == s->len)) {
            if (fin) s->fin = 1;
            return 0;
        }
        if (sid != VLINK_XFER_STREAM || !len || len > OOO_RUN_MAX || s->len > OOO_RUN_MAX - len) continue;
        if (!s->fin && off >= s->off && off - s->off == s->len) tail = s;
        if (!fin && s->off >= off && s->off - off == len) head = s;
    }
    /* A single missing packet can hold back more than MAX_OOO file packets.
     * Pack adjacent bytes into bounded runs without crossing a transfer FIN. */
    if (tail || head) {
        ooo_seg *s = tail ? tail : head;
        uint8_t *grown = (uint8_t *)realloc(s->data, s->len + len);
        if (!grown) return -1;
        if (tail) {
            memcpy(grown + s->len, data, len);
            s->fin = (uint8_t)fin;
        } else {
            memmove(grown + len, grown, s->len);
            memcpy(grown, data, len);
            s->off = off;
        }
        s->data = grown;
        s->len += len;
        return 0;
    }
    if (c->nooo >= MAX_OOO) {
        strncpy(c->close_reason, "ooo-full", sizeof c->close_reason - 1);
        return -1;
    }
    c->ooo[c->nooo].data = (uint8_t *)malloc(len ? len : 1);
    if (!c->ooo[c->nooo].data) return -1;
    if (len > 0) memcpy(c->ooo[c->nooo].data, data, len);
    c->ooo[c->nooo].off = off;
    c->ooo[c->nooo].len = len;
    c->ooo[c->nooo].sid = sid;
    c->ooo[c->nooo].fin = (uint8_t)(fin ? 1 : 0);
    c->nooo++;
    return 0;
}

static void drain_ooo(vlink_conn *c) {
    int progress = 1;

    while (progress) {
        int i;
        progress = 0;
        for (i = 0; i < c->nooo; i++) {
            ooo_seg *s = &c->ooo[i];
            uint64_t *next = s->sid == VLINK_XFER_STREAM ? &c->xrcv_next : &c->rcv_next;
            if (s->off <= *next && s->off + s->len > *next) {
                size_t skip = (size_t)(*next - s->off);
                size_t take = s->len - skip;
                if (s->sid == VLINK_XFER_STREAM) {
                    if (xrbuf_reserve(c, take) != 0) return;
                    memcpy(c->xrbuf + c->xrlen, s->data + skip, take);
                    c->xrlen += take;
                    if (s->fin) {
                        c->xfin_recv_off = s->off + s->len;
                        c->xfin_recv_known = 1;
                    }
                } else {
                    if (rbuf_reserve(c, take) != 0) return;
                    memcpy(c->rbuf + c->rlen, s->data + skip, take);
                    c->rlen += take;
                }
                *next += take;
                free(s->data);
                memmove(&c->ooo[i], &c->ooo[i + 1],
                        (size_t)(c->nooo - i - 1) * sizeof(ooo_seg));
                c->nooo--;
                progress = 1;
                break;
            }
            if (s->off + s->len <= *next) {
                /* Fully duplicate (or zero-length FIN at *next); preserve FIN and drop. */
                if (s->fin && s->sid == VLINK_XFER_STREAM && s->off + s->len == *next) {
                    c->xfin_recv_off = s->off + s->len;
                    c->xfin_recv_known = 1;
                }
                free(s->data);
                memmove(&c->ooo[i], &c->ooo[i + 1],
                        (size_t)(c->nooo - i - 1) * sizeof(ooo_seg));
                c->nooo--;
                progress = 1;
                break;
            }
        }
    }
}

static int recv_stream(vlink_conn *c, uint64_t off, uint8_t flags, const uint8_t *data,
                       size_t len) {
    uint64_t end = off + len;

    if (len == 0 && (flags & VLINK_STREAM_FIN) == 0) return 0;
    if (end > c->rcv_max) {
        strncpy(c->close_reason, "flow-control", sizeof c->close_reason - 1);
        return -1;
    }
    if (flags & VLINK_STREAM_FIN) c->fin_recv_off = end;

    if (end <= c->rcv_next) {
        /* Old data; keep the FIN knowledge and move on. */
    } else if (off <= c->rcv_next) {
        size_t skip = (size_t)(c->rcv_next - off);
        size_t take = len - skip;

        if (rbuf_reserve(c, take) != 0) return -1;
        memcpy(c->rbuf + c->rlen, data + skip, take);
        c->rlen += take;
        c->rcv_next += take;
    } else {
        if (ooo_add(c, VLINK_CONTROL_STREAM, off, 0, data, len) != 0) return -1;
    }

    drain_ooo(c);
    if (c->fin_recv_off != 0 && c->rcv_next >= c->fin_recv_off) c->fin_recv = 1;
    return 0;
}

/* ---- in-flight ---- */

static uint64_t bytes_in_flight(const vlink_conn *c) {
    uint64_t sum = 0;
    int i;
    for (i = 0; i < c->ninflight; i++) {
        if (!c->inflight[i].acked) sum += c->inflight[i].len + (c->inflight[i].fin ? 1u : 0u);
    }
    return sum;
}

static const inflight_ent *oldest_inflight(const vlink_conn *c) {
    const inflight_ent *best = NULL;
    int i;
    for (i = 0; i < c->ninflight; i++) {
        if (c->inflight[i].acked) continue;
        if (!best || c->inflight[i].off < best->off) best = &c->inflight[i];
    }
    return best;
}

/* Drop acknowledged entries. The table only ever grows by reusing acked slots,
 * so without this a long transfer eventually fills it with dead entries and the
 * sender stalls (observed on a WAN run: 4092 entries, 3 unacked, ~0.1 MiB/s). */
static void inflight_compact(vlink_conn *c) {
    int i, w = 0;
    for (i = 0; i < c->ninflight; i++) {
        if (c->inflight[i].acked) continue;
        if (w != i) c->inflight[w] = c->inflight[i];
        w++;
    }
    c->ninflight = w;
}

static int mux_slot(const vlink_conn *c, uint32_t sid) {
    for (unsigned i = 0; i < VL_MUX_SLOTS; ++i)
        if (c->mux[i].sid == sid) return (int)i;
    return -1;
}

static const uint8_t *retx_data(const vlink_conn *c, const inflight_ent *e) {
    /* FIN at the end offset has no backing byte, even on an empty stream. */
    static const uint8_t empty = 0;
    if (e->fin && !e->len) return &empty;
    if (e->sid >= VL_MUX_FIRST) {
        int slot = mux_slot(c, e->sid);
        if (slot < 0 || e->off < c->mux[slot].acked || !c->mux[slot].tx || !c->mux[slot].tx_cap)
            return NULL;
        return c->mux[slot].tx + (e->off & (c->mux[slot].tx_cap - 1u));
    }
    return e->sid == VLINK_XFER_STREAM ? sbuf_at_x(c, e->off) : sbuf_at(c, e->off);
}

static void track_attempt(vlink_conn *c, inflight_ent *e, uint32_t pn, uint64_t now) {
    e->pn = pn;
    /* emit reserves the immediately following PN for a redundant copy. */
    e->copy_pn = c->next_pn == pn + 2u ? pn + 1u : 0;
    e->sent_ms = now;
    e->lost_marked = 0;
    e->path = (uint8_t)(c->tx_path >= 0 && c->tx_path < 4 ? c->tx_path : 0);
    c->win_sent[e->path]++;
}

static void track_retry(vlink_conn *c, inflight_ent *e, uint32_t pn, uint64_t now) {
    if (e->sid >= VL_MUX_FIRST) {
        int slot = mux_slot(c, e->sid);
        if (slot >= 0) c->mux[slot].retries++;
    }
    track_attempt(c, e, pn, now);
    if (e->retx_cnt < 255u) e->retx_cnt++;
    c->pn_time_ok[pn & PN_TIME_MASK] = 0;
    c->retransmits++;
}

static int inflight_add(vlink_conn *c, uint32_t pn, uint32_t sid, uint64_t off, uint32_t len,
                        int fin, uint64_t now) {
    int i;
    for (i = 0; i < c->ninflight; i++) {
        if (c->inflight[i].acked) {
            break;
        }
    }
    if (i == c->ninflight) {
        if (c->ninflight >= MAX_INFLIGHT) return -2; /* table full: retry later */
        if (c->ninflight >= c->ninflight_cap) {
            int cap = c->ninflight_cap ? c->ninflight_cap * 2 : 64;
            inflight_ent *grown;
            if (cap > MAX_INFLIGHT) cap = MAX_INFLIGHT;
            grown = (inflight_ent *)realloc(c->inflight, (size_t)cap * sizeof *grown);
            if (!grown) return -1;
            memset(grown + c->ninflight_cap, 0,
                   (size_t)(cap - c->ninflight_cap) * sizeof *grown);
            c->inflight = grown;
            c->ninflight_cap = cap;
        }
        c->ninflight++;
    }
    c->inflight[i].orig_pn = pn;
    c->inflight[i].first_sent_ms = now;
    c->inflight[i].sid = sid;
    c->inflight[i].off = off;
    c->inflight[i].len = len;
    c->inflight[i].fin = (uint8_t)(fin ? 1 : 0);
    c->inflight[i].acked = 0;
    c->inflight[i].retx_cnt = 0;
    track_attempt(c, &c->inflight[i], pn, now);
    return 0;
}

/* ---- RTT ---- */

static void rtt_sample(vlink_conn *c, uint32_t sample) {
    int32_t delta;
    int32_t absd;
    uint32_t rto_floor;

    if (sample == 0) sample = 1;
    c->latest_rtt = sample;
    if (c->srtt == 0) {
        c->srtt = sample;
        c->rttvar = sample / 2;
    } else {
        delta = (int32_t)sample - (int32_t)c->srtt;
        c->srtt = (uint32_t)((int32_t)c->srtt + (delta >> 3));
        absd = delta < 0 ? -delta : delta;
        c->rttvar = (uint32_t)((int32_t)c->rttvar + ((absd - (int32_t)c->rttvar) >> 2));
    }
    /* Dynamic RTO: srtt + 4*rttvar, with a floor proportional to srtt so low-RTT
     * LAN links recover quickly while WAN links avoid premature timeouts. */
    c->rto = c->srtt + 4u * c->rttvar;
    rto_floor = c->srtt + (c->srtt >> 1) + 20u;
    if (rto_floor < RTO_MIN) rto_floor = RTO_MIN;
    if (c->rto < rto_floor) c->rto = rto_floor;
    if (c->rto > RTO_MAX) c->rto = RTO_MAX;
    vlink_cc_on_rtt(&c->cc, c->srtt);
}

/* ---- packet emission ---- */

/* Drop every long-term and session secret. Called once the CLOSE has been
 * sealed, or when the connection is freed. */
static void wipe_handshake(vlink_conn *c) {
    if (c->hs_wiped) return;
    c->hs_wiped = 1;
    crypto_wipe(&c->hs, sizeof c->hs);
    crypto_wipe(c->s_priv, sizeof c->s_priv);
    crypto_wipe(c->psk, sizeof c->psk);
}

/* Long-term secrets plus the 1-RTT keys; only when the connection is gone. */
static void wipe_keys(vlink_conn *c) {
    wipe_handshake(c);
    crypto_wipe(&c->send_c, sizeof c->send_c);
    crypto_wipe(&c->recv_c, sizeof c->recv_c);
}

static void put_be64(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static int path_index(const vlink_conn *c, uint32_t id) {
    int i;
    for (i = 0; i < c->npaths; i++) {
        if (c->path_ids[i] == id) return i;
    }
    return -1;
}

int vlink_conn_path_add(vlink_conn *c, uint32_t id) {
    if (!c) return -1;
    if (path_index(c, id) >= 0) return 0;
    if (c->npaths >= 4) return -1;
    c->path_ids[c->npaths] = id;
    c->path_srtt[c->npaths] = 0;
    c->path_validated[c->npaths] = id == c->path_ids[0];
    c->path_challenge[c->npaths] = 0;
    c->path_probe_at[c->npaths] = 0;
    c->npaths++;
    if (c->npaths > 1) {
        c->path_add_pending = 1;
        c->path_add_id = id;
    }
    return 0;
}

static void reset_sample(vlink_conn *c, int i) {
    memset(&c->quality[i], 0, sizeof c->quality[i]);
    c->measuring &= ~(1u << i);
    c->measured[i] = c->probe_due[i] = 0;
    c->missed[i] = c->better[i] = 0;
}

static uint64_t probe_interval(const vlink_conn *c) {
    if (c->activity == VLINK_ACTIVITY_BACKGROUND) return c->network ? 15000 : 10000;
    if (c->network & (VLINK_NET_CONSTRAINED | VLINK_NET_LOW_POWER | VLINK_NET_UNAVAILABLE)) return 12000;
    return c->network & VLINK_NET_METERED ? 8000 : 2000;
}

static int warm_path(const vlink_conn *c, int i, uint64_t now) {
    uint64_t max_age = probe_interval(c) + 4000;
    return !(c->network & VLINK_NET_UNAVAILABLE) && c->path_validated[i] && c->measured[i] && now >= c->measured[i] &&
           now - c->measured[i] <= max_age && !c->missed[i] && now >= c->path_backoff_until[i] &&
           (!c->path_last_fail[i] || (now >= c->path_last_fail[i] && now - c->path_last_fail[i] >= 3000));
}

static int best_standby(const vlink_conn *c, uint64_t now) {
    int best = -1;
    uint64_t score = UINT64_MAX;
    for (int i = 0; i < c->npaths; ++i) {
        if (i == c->active_path || !warm_path(c, i, now)) continue;
        uint64_t cost = (uint64_t)c->quality[i].smoothed_ms + c->quality[i].jitter_ms;
        if (cost < score) { best = i; score = cost; }
    }
    return best;
}

static uint64_t stall_budget(const vlink_conn *c) {
    uint64_t budget = 3ull * c->srtt;
    return (budget < 200 ? 200 : budget) + 1;
}

static uint64_t stalled_at(const vlink_conn *c) {
    const inflight_ent *e = oldest_inflight(c);
    if (!e) return UINT64_MAX;
    uint64_t base = e->first_sent_ms > c->last_ack_ms ? e->first_sent_ms : c->last_ack_ms;
    return base + stall_budget(c);
}

vlink_result vl_conn_quality(const vlink_conn *c, int i, uint64_t now, vlink_path_quality *out) {
    if (!c || !out || i < 0 || i >= c->npaths) return VLINK_E_INVALID_ARGUMENT;
    *out = c->quality[i];
    out->id = c->path_ids[i];
    out->active = i == c->active_path;
    out->warm = warm_path(c, i, now);
    out->age_ms = c->measured[i] && now >= c->measured[i] ? now - c->measured[i] : UINT64_MAX;
    return VLINK_OK;
}

int vlink_conn_path_drop(vlink_conn *c, uint32_t id) {
    int i, alt = -1;
    if (!c) return -1;
    i = path_index(c, id);
    if (i < 0) return -1;
    reset_sample(c, i);
    c->path_validated[i] = 0;
    c->path_srtt[i] = 0;
    c->path_probe_tries[i] = 0;
    c->resp_pending &= ~(1u << i);
    c->probe_pending &= ~(1u << i);
    c->path_probe_at[i] = 0;
    c->path_ok_at[i] = 0;
    c->path_probe_ok_streak[i] = 0;
    c->path_healthy_wins[i] = 0;
    if (c->reliable_path == i) {
        c->reliable = 0;
        c->reliable_path = -1;
    }
    for (alt = 0; alt < c->npaths; alt++) {
        if (alt != i && c->path_validated[alt]) break;
    }
    if (alt >= c->npaths) {
        if (c->active_path == i) c->active_path = 0;
        if (c->tx_path == i) c->tx_path = 0;
        return -1; /* nothing left to send on */
    }
    if (c->active_path == i) c->active_path = alt;
    if (c->tx_path == i) c->tx_path = alt;
    return 0;
}

int vlink_conn_path_count(const vlink_conn *c) { return c ? c->npaths : 0; }

uint32_t vlink_conn_path_id(const vlink_conn *c, int index) {
    if (!c || index < 0 || index >= c->npaths) return 0;
    return c->path_ids[index];
}

uint64_t vlink_conn_path_reply_ms(const vlink_conn *c, int index) {
    return c && index >= 0 && index < c->npaths ? c->path_ok_at[index] : 0;
}

int vlink_conn_path_validated(const vlink_conn *c, int index) {
    if (!c || index < 0 || index >= c->npaths) return 0;
    return c->path_validated[index];
}

uint32_t vlink_conn_path_srtt(const vlink_conn *c, int index) {
    if (!c || index < 0 || index >= c->npaths) return 0;
    return c->path_srtt[index];
}

int vlink_conn_path_active(const vlink_conn *c) { return c ? c->active_path : -1; }

int vlink_conn_path_use(vlink_conn *c, uint32_t id) {
    int i;
    if (!c) return -1;
    i = path_index(c, id);
    if (i < 0 || !c->path_validated[i]) return -1;
    c->active_path = i;
    c->tx_path = i;
    return 0;
}

int vlink_conn_path_probe(vlink_conn *c, uint32_t id, uint64_t now) {
    int i;
    if (!c) return -1;
    i = path_index(c, id);
    if (i < 0) return -1;
    c->probe_pending |= 1u << i;
    c->path_challenge[i] = c->activity ? (UINT64_MAX - ++c->challenge_seq) : now;
    c->path_probe_at[i] = now;
    return 0;
}

vlink_result vl_conn_activity(vlink_conn *c, vlink_activity mode, uint64_t now) {
    if (!c || (unsigned)mode > VLINK_ACTIVITY_RESUME) return VLINK_E_INVALID_ARGUMENT;
    if (c->state != VLINK_CONN_OPEN) return VLINK_E_CLOSED;
    if (mode == c->activity) return VLINK_OK;
    int resume = mode == VLINK_ACTIVITY_RESUME ||
                 (mode == VLINK_ACTIVITY_INTERACTIVE && c->activity == VLINK_ACTIVITY_BACKGROUND);
    c->activity = resume ? VLINK_ACTIVITY_INTERACTIVE : mode;
    /* Repeated network notifications must not postpone the failure deadline. */
    if (resume && c->resume_until) return VLINK_OK;
    /* NWPathMonitor can still be unsatisfied on the first foreground poll.
     * Keep an overdue session briefly, without inventing a receive timestamp. */
    if (!resume) c->route_grace = 0;
    else if (!c->route_grace) c->route_grace = now + 3000;
    c->resume_until = resume && !(c->network & VLINK_NET_UNAVAILABLE) ? now + 1800 : 0;
    c->switch_after = now;
    for (int i = 0; i < c->npaths; ++i) {
        /* An attachment handshake already in flight owns its challenge. */
        if (!c->path_validated[i]) {
            if (c->path_probe_at[i]) c->measuring |= 1u << i;
            continue;
        }
        reset_sample(c, i);
        if (resume) {
            c->path_backoff_until[i] = c->path_last_fail[i] = 0;
            c->path_probe_ok_streak[i] = 0;
        }
        if (c->activity == VLINK_ACTIVITY_INTERACTIVE && !(c->network & VLINK_NET_UNAVAILABLE))
            (void)vlink_conn_path_probe(c, c->path_ids[i], now);
        else c->probe_due[i] = now + probe_interval(c);
    }
    return VLINK_OK;
}

uint64_t vl_conn_wake_deadline(const vlink_conn *c) {
    return c->resume_until ? c->resume_until : c->route_grace;
}

void vl_conn_network(vlink_conn *c, unsigned flags, uint64_t now) {
    uint64_t old = probe_interval(c);
    c->network = flags & ~(unsigned)VLINK_NET_CHANGED;
    if (!c->activity) return;
    /* No route is not a failed handshake. Avoid expiring a wake check during
     * a brief Wi-Fi -> cellular gap; retain the normal peer idle limit. */
    if (flags & VLINK_NET_UNAVAILABLE) {
        c->resume_until = 0;
        for (int i = 0; i < c->npaths; ++i) {
            if (!c->path_validated[i]) continue;
            reset_sample(c, i);
            c->probe_pending &= ~(1u << i);
        }
        return;
    } else if ((flags & VLINK_NET_CHANGED) && c->activity == VLINK_ACTIVITY_INTERACTIVE) {
        uint64_t deadline = c->resume_until;
        c->resume_until = 0;
        (void)vl_conn_activity(c, VLINK_ACTIVITY_RESUME, now);
        if (deadline) c->resume_until = deadline;
        return;
    }
    if (old == probe_interval(c)) return;
    for (int i = 0; i < c->npaths; ++i) {
        if (!c->path_validated[i] || (c->measuring & (1u << i))) continue;
        c->probe_due[i] = (c->measured[i] ? c->measured[i] : now) + probe_interval(c);
    }
}

int vl_conn_replace_standby(const vlink_conn *c, int i, uint64_t now) {
    return c->activity == VLINK_ACTIVITY_INTERACTIVE && !c->resume_until && i >= 0 && i < c->npaths &&
           i != c->active_path && c->missed[i] >= 2 && warm_path(c, c->active_path, now);
}

static void prefer_path(vlink_conn *c, int i, uint64_t now, const char *why) {
    c->active_path = c->tx_path = i;
    c->switch_after = now + 5000;
    memset(c->better, 0, sizeof c->better);
    snprintf(c->policy_reason, sizeof c->policy_reason, "%s", why);
}

static void sample_reply(vlink_conn *c, int i, uint64_t now) {
    vlink_path_quality *q = &c->quality[i];
    uint32_t ms = c->path_srtt[i] ? c->path_srtt[i] : 1;
    uint32_t delta = ms > q->rtt_ms ? ms - q->rtt_ms : q->rtt_ms - ms;
    q->jitter_ms = q->replies ? (uint32_t)((3ull * q->jitter_ms + delta + 2) / 4) : 0;
    q->smoothed_ms = q->replies ? (uint32_t)((3ull * q->smoothed_ms + ms + 2) / 4) : ms;
    q->rtt_ms = ms;
    q->replies++;
    c->measured[i] = now;
    c->missed[i] = 0;
    if (c->resume_until) {
        c->resume_until = 0;
        c->route_grace = 0;
        prefer_path(c, i, now, "resume-first-reply");
        return;
    }
    int cur = c->active_path;
    if (cur == i || c->activity != VLINK_ACTIVITY_INTERACTIVE || !warm_path(c, i, now)) return;
    if (c->missed[cur] >= 2) {
        prefer_path(c, i, now, "warm-failover");
        return;
    }
    /* A marginal improvement is not worth reordering a live stream. */
    uint64_t cost = (uint64_t)q->smoothed_ms + q->jitter_ms;
    uint64_t current = (uint64_t)c->quality[cur].smoothed_ms + c->quality[cur].jitter_ms;
    if (now < c->switch_after || !warm_path(c, cur, now) || cost + 10 >= current || cost * 5 >= current * 4)
        c->better[i] = 0;
    else if (++c->better[i] >= 3) prefer_path(c, i, now, "sustained-latency");
}

/* The path used for the packet just handed to the writer; -1 when unknown. */
int vlink_conn_tx_path(const vlink_conn *c) { return c ? c->tx_path : -1; }

int vlink_conn_current_path(const vlink_conn *c) { return c ? c->active_path : -1; }

int vlink_conn_last_rx_path(const vlink_conn *c) { return c ? c->last_rx_path : 0; }
int vlink_conn_last_rx_ok(const vlink_conn *c) { return c ? c->last_rx_ok : 0; }

const char *vlink_conn_policy_reason(const vlink_conn *c) {
    return c ? c->policy_reason : "";
}

int vlink_conn_set_redundant(vlink_conn *c, int on, uint32_t backup_path_id) {
    int idx;
    if (!c) return -1;
    if (!on) {
        c->redundant = 0;
        return 0;
    }
    idx = path_index(c, backup_path_id);
    /* Only a validated path may carry the redundant copy. */
    if (idx < 0 || idx == c->active_path || !c->path_validated[idx]) return -1;
    c->redundant = 1;
    c->redundant_path = idx;
    return 0;
}

static int emit(vlink_conn *c, vlink_write_fn write, void *ctx, uint32_t pn) {
    uint8_t hdr[24];
    size_t hlen = 0;
    int use_path = c->npaths > 1;
    uint32_t pid = 0;

    if (c->tx_path >= 0 && c->tx_path < 4 && c->npaths > 1) pid = c->path_ids[c->tx_path];
    vbuf_reset(&c->tx);
    hdr[hlen++] = (uint8_t)(VLINK_PKT_SHORT | (use_path ? 0x02u : 0u));
    hdr[hlen++] = 0;
    put_be64(hdr + hlen, c->peer_cid);
    hlen += 8;
    /* docs/03 §1.2: path id (when present) comes before the packet number. */
    if (use_path) {
        hdr[hlen++] = (uint8_t)(pid >> 24);
        hdr[hlen++] = (uint8_t)(pid >> 16);
        hdr[hlen++] = (uint8_t)(pid >> 8);
        hdr[hlen++] = (uint8_t)pid;
    }
    {
        int i;
        for (i = 3; i >= 0; i--) hdr[hlen++] = (uint8_t)(pn >> (8 * i));
    }

    if (vbuf_put(&c->tx, hdr, hlen) != 0) {
                return -1;
    }
    if (c->hs_active && c->hs_done) {
        uint8_t sealed[VLINK_MAX_PACKET];
        size_t sn = 0;
        if (vnoise_seal(&c->send_c, pn, hdr, hlen, c->fx.p, c->fx.len, sealed, sizeof sealed,
                        &sn) != 0) {
                        return -1;
        }
        if (vbuf_put(&c->tx, sealed, sn) != 0) return -1;
    } else if (vbuf_put(&c->tx, c->fx.p, c->fx.len) != 0) {
        return -1;
    }
    write(ctx, c->tx.p, c->tx.len);
    c->pkts_sent++;
    c->bytes_sent += c->tx.len;

    /* Lane C redundancy: the same frames go out on the backup path with a
     * fresh packet number; the receiver dedupes at the frame/stream level. */
    if (c->redundant && c->dup_ok && c->redundant_path != c->tx_path &&
        c->path_validated[c->redundant_path]) {
        uint32_t pn2 = c->next_pn++;
        int saved = c->tx_path;
        c->tx_path = c->redundant_path;
        {
            uint8_t hdr2[24];
            size_t h2 = 0;
            uint32_t rpid = c->path_ids[c->redundant_path];
            vbuf_reset(&c->tx);
            hdr2[h2++] = (uint8_t)(VLINK_PKT_SHORT | 0x02u);
            hdr2[h2++] = 0;
            put_be64(hdr2 + h2, c->peer_cid);
            h2 += 8;
            hdr2[h2++] = (uint8_t)(rpid >> 24);
            hdr2[h2++] = (uint8_t)(rpid >> 16);
            hdr2[h2++] = (uint8_t)(rpid >> 8);
            hdr2[h2++] = (uint8_t)rpid;
            hdr2[h2++] = (uint8_t)(pn2 >> 24);
            hdr2[h2++] = (uint8_t)(pn2 >> 16);
            hdr2[h2++] = (uint8_t)(pn2 >> 8);
            hdr2[h2++] = (uint8_t)pn2;
            if (vbuf_put(&c->tx, hdr2, h2) == 0) {
                if (c->hs_active && c->hs_done) {
                    uint8_t sealed[VLINK_MAX_PACKET];
                    size_t sn = 0;
                    if (vnoise_seal(&c->send_c, pn2, hdr2, h2, c->fx.p, c->fx.len, sealed,
                                    sizeof sealed, &sn) == 0 &&
                        vbuf_put(&c->tx, sealed, sn) == 0) {
                        write(ctx, c->tx.p, c->tx.len);
                        c->pkts_sent++;
                        c->bytes_sent += c->tx.len;
                    }
                } else if (vbuf_put(&c->tx, c->fx.p, c->fx.len) == 0) {
                    write(ctx, c->tx.p, c->tx.len);
                    c->pkts_sent++;
                    c->bytes_sent += c->tx.len;
                }
            }
        }
        c->tx_path = saved;
    }
    return 0;
}

/* Builds and sends this side's next handshake message, caching the bytes so a
 * lost initial can be retransmitted verbatim. */
static int write_handshake(vlink_conn *c, vlink_write_fn write, void *ctx, uint64_t now) {
    int msg = c->hs.step + 1;
    int my_turn = c->role == VLINK_ROLE_DIALER ? (msg == 1 || msg == 3) : (msg == 2);
    uint8_t payload[160];
    size_t plen = 0;
    uint8_t out[512];
    size_t n = 0;
    uint8_t eph[32];
    int i;

    if (!my_turn) return 0;

    /* Escape the name so a quote or backslash cannot forge the JSON. */
    {
        char esc[96];
        size_t in = 0;
        size_t o = 0;
        while (c->name[in] && o + 3 < sizeof esc) {
            unsigned char ch = (unsigned char)c->name[in++];
            if (ch == '"' || ch == '\\') {
                esc[o++] = '\\';
                esc[o++] = (char)ch;
            } else if (ch < 0x20) {
                esc[o++] = ' ';
            } else {
                esc[o++] = (char)ch;
            }
        }
        esc[o] = 0;
        plen = (size_t)snprintf((char *)payload, sizeof payload, "{\"name\":\"%s\"}", esc);
    }
    if (plen >= sizeof payload) plen = 0;

    memset(eph, 0, sizeof eph);
    if (msg == 1 || msg == 2) {
        if (!c->rng) return -1;
        for (i = 0; i < 4; i++) {
            uint64_t r = c->rng(c->rng_ctx);
            int k;
            for (k = 0; k < 8; k++) eph[i * 8 + k] = (uint8_t)(r >> (8 * k));
        }
    }
    if (vnoise_write(&c->hs, (msg == 1 || msg == 2) ? eph : NULL, payload, plen, out, sizeof out,
                     &n) != 0)
        return -1;

    vbuf_reset(&c->fx);
    if (vframe_handshake(&c->fx, (uint8_t)msg, out, n) != 0) return -1;
    vbuf_reset(&c->tx);
    if (vpacket_write_initial(&c->tx, c->peer_cid, c->local_cid, 0, c->hs_mode, c->fx.p,
                              c->fx.len) != 0)
        return -1;

    /* Prepare the cache and keys before publishing a final handshake. */
    free(c->hs_last);
    c->hs_last = (uint8_t *)malloc(c->tx.len);
    if (!c->hs_last) return -1;
    memcpy(c->hs_last, c->tx.p, c->tx.len);
    c->hs_last_len = c->tx.len;
    c->hs_last_step = c->hs.step;

    if (c->hs.step == 3) {
        int sp = vnoise_split(&c->hs, &c->send_c, &c->recv_c);
        if (sp != 0) return -1;
        c->hs_done = 1;
        c->tag_len = 16;
        c->state = VLINK_CONN_OPEN;
        memcpy(c->hs_hash, c->hs.h, 64);
        if (c->hs.have_rs) {
            memcpy(c->peer_static, c->hs.rs, 32);
            c->have_peer_static = 1;
        }
        wipe_handshake(c);
    }
    write(ctx, c->tx.p, c->tx.len);
    c->pkts_sent++;
    c->bytes_sent += c->tx.len;
    (void)now;
    return 1;
}

void vlink_conn_defer_finish(vlink_conn *c) { c->defer_finish = 1; }

const uint8_t *vlink_conn_candidate_key(const vlink_conn *c) {
    if (!c->defer_finish || c->role != VLINK_ROLE_DIALER || c->state != VLINK_CONN_CONNECTING ||
        c->hs.step != 2 || !c->hs.have_rs) return NULL;
    return c->hs.rs;
}

int vlink_conn_commit_finish(vlink_conn *c, vlink_write_fn write, void *ctx, uint64_t now) {
    if (!vlink_conn_candidate_key(c) || !write || now >= c->hs_deadline) return -1;
    c->defer_finish = 0;
    return write_handshake(c, write, ctx, now) == 1 && c->state == VLINK_CONN_OPEN ? 0 : -1;
}

/* ---- ACK handling ---- */

static int pn_in_ranges(uint32_t pn, uint32_t largest, const vlink_ack_range *r,
                        size_t count) {
    uint64_t high = largest;
    size_t i;
    for (i = 0; i < count; i++) {
        uint64_t low = high - r[i].len;
        if ((uint64_t)pn >= low && (uint64_t)pn <= high) return 1;
        if (i + 1 < count) high = low - r[i + 1].gap - 1;
    }
    return 0;
}

static void handle_ack(vlink_conn *c, uint64_t now, uint32_t largest, const vlink_ack_range *r,
                       size_t count) {
    int dup = c->have_peer_ack && largest == c->peer_ack_largest;
    uint64_t newly = 0;
    uint64_t min_ctrl = UINT64_MAX;
    uint64_t min_xfer = UINT64_MAX;
    uint64_t mux_min[VL_MUX_SLOTS];
    if (c->max_data_retry && pn_in_ranges(c->max_data_pn, largest, r, count)) c->max_data_retry = 0;
    for (unsigned slot = 0; slot < VL_MUX_SLOTS; ++slot) {
        vl_mux *s = &c->mux[slot];
        mux_min[slot] = s->sent;
        if (s->credit_retry && pn_in_ranges(s->credit_pn, largest, r, count)) s->credit_retry = 0;
    }
    int got_spurious = 0;
    int got_ctrl_spurious = 0;
    int newly_fresh = 0;
    int i;

    /* RTT sample before loss detection so loss_delay reflects the freshest RTT.
     * Only un-retransmitted packets have pn_time_ok set (Karn's algorithm). */
    for (i = 0; i < c->ninflight; i++) {
        if (!c->inflight[i].acked && c->inflight[i].pn == largest &&
            c->pn_time_ok[largest & PN_TIME_MASK] && c->pn_time[largest & PN_TIME_MASK] <= now) {
            rtt_sample(c, (uint32_t)(now - c->pn_time[largest & PN_TIME_MASK]));
            c->pn_time_ok[largest & PN_TIME_MASK] = 0;
            break;
        }
    }

    for (i = 0; i < c->ninflight; i++) {
        inflight_ent *e = &c->inflight[i];
        int hit_cur, hit_orig;
        if (e->acked) continue;
        hit_cur = pn_in_ranges(e->pn, largest, r, count);
        hit_orig = !hit_cur && e->retx_cnt > 0 && pn_in_ranges(e->orig_pn, largest, r, count);
        if (hit_cur || hit_orig || (e->copy_pn && pn_in_ranges(e->copy_pn, largest, r, count))) {
            if (hit_cur && !e->lost_marked) c->win_acked[e->path]++;
            e->acked = 1;
            e->lost_marked = 0;
            if (e->retx_cnt == 0) newly_fresh = 1;
            if (hit_orig) {
                /* Original packet arrived after we already retransmitted it:
                 * spurious retransmit (RFC 9002 §6.1). Widen reordering leeway. */
                c->spurious_retx++;
                if (e->sid == VLINK_CONTROL_STREAM) got_ctrl_spurious = 1;
                else got_spurious = 1;
            }
            if (e->fin && e->sid == VLINK_XFER_STREAM) c->xfin_acked = 1;
            newly += e->len + (e->fin ? 1u : 0u);
        } else if (e->sid == VLINK_XFER_STREAM) {
            if (e->off < min_xfer) min_xfer = e->off;
        } else if (e->sid == VLINK_CONTROL_STREAM && e->off < min_ctrl) {
            min_ctrl = e->off;
        }
        if (e->sid >= VL_MUX_FIRST) {
            int slot = mux_slot(c, e->sid);
            if (slot < 0) continue;
            if (e->acked && e->fin) c->mux[slot].fin_acked = 1;
            if (!e->acked && e->off < mux_min[slot]) mux_min[slot] = e->off;
        }
    }

    if (got_spurious || got_ctrl_spurious) {
        c->clean_acks = 0;
        if (got_spurious && c->pkt_thresh < 8u) c->pkt_thresh++;
        if (got_ctrl_spurious && c->ctrl_pkt_thresh < 8u) c->ctrl_pkt_thresh++;
        if (c->time_thresh_num < 14u) c->time_thresh_num++;
    } else if (newly > 0) {
        c->clean_acks++;
        if (c->clean_acks >= 64u) {
            c->clean_acks = 0;
            if (c->pkt_thresh > 3u) c->pkt_thresh--;
            if (c->ctrl_pkt_thresh > 1u) c->ctrl_pkt_thresh--;
            if (c->time_thresh_num > 9u) c->time_thresh_num--;
        }
    }

    if (newly > 0) {
        /* Nothing in flight: only bytes actually sent (snd_nxt) may be
         * released. Using queued_end() here would throw away unsent data. */
        if (min_ctrl == UINT64_MAX) min_ctrl = c->snd_nxt;
        sbuf_consume(c, min_ctrl);
        for (unsigned slot = 0; slot < VL_MUX_SLOTS; ++slot) c->mux[slot].acked = mux_min[slot];
        if (min_xfer != UINT64_MAX) {
            xbuf_consume(c, min_xfer);
        } else if (c->xfer_active) {
            xbuf_consume(c, c->xsnd_nxt);
        }
        c->dup_acks = 0;
        {
            uint32_t bif_now = (uint32_t)bytes_in_flight(c);
            int app_lim = (bif_now < c->cc.cwnd / 2u);
            if (conn_reliable(c)) vlink_cc_set_algo(&c->cc, VLINK_CC_ALGO_SSCP, now);
            if (!conn_reliable(c) && c->cc.algo != VLINK_CC_ALGO_BBR2) {
#if defined(__GNUC__) || defined(__clang__)
                static int cc_mode_cached = -1;
                int mode = __atomic_load_n(&cc_mode_cached, __ATOMIC_RELAXED);
                if (mode < 0) {
                    const char *cc_env = getenv("VLINK_CC_MODE");
                    mode = (cc_env && strcmp(cc_env, "sscp") == 0) ? 0 : 1;
                    __atomic_store_n(&cc_mode_cached, mode, __ATOMIC_RELAXED);
                }
                if (mode == 1)
                    vlink_cc_set_algo(&c->cc, VLINK_CC_ALGO_BBR2, now);
#else
                const char *cc_env = getenv("VLINK_CC_MODE");
                if (!cc_env || strcmp(cc_env, "sscp") != 0)
                    vlink_cc_set_algo(&c->cc, VLINK_CC_ALGO_BBR2, now);
#endif
            }
            if (conn_reliable(c)) vlink_cc_on_ack(&c->cc, (uint32_t)newly);
            else vlink_cc_on_ack_ex(&c->cc, (uint32_t)newly, bif_now, app_lim, now);
        }
        if (newly_fresh) c->backoff = 0;
        c->last_ack_ms = now;
        c->pto_at = 0;
        c->pto_count = 0;
    } else if (dup) {
        c->dup_acks++;
    }

    c->peer_ack_largest = largest;
    c->have_peer_ack = 1;
    if (c->xfin_acked && c->xfin_sent) {
        int q;
        int pending = 0;
        /* A SACK can confirm the FIN packet while earlier segments are still
         * missing, so "FIN acked" alone does not mean the transfer is complete:
         * keep retransmitting until every segment of it is acknowledged. */
        for (q = 0; q < c->ninflight; q++) {
            if (!c->inflight[q].acked && c->inflight[q].sid == VLINK_XFER_STREAM) {
                pending = 1;
                break;
            }
        }
        if (!pending) {
            c->xfer_fin_done = 1;
            c->xfer_active = 0;
        }
    }

    /* RFC 9002 / RACK-style loss detection: mark all unacked packets behind
     * largest_acked that exceed either the dynamic packet threshold or the
     * dynamic time threshold (loss_delay = time_thresh_num/8 * max(srtt, latest_rtt)).
     * Marked segments are drained smoothly through the pacer in flush(). */
    {
        uint32_t max_rtt = c->latest_rtt > c->srtt ? c->latest_rtt : c->srtt;
        uint64_t loss_delay = max_rtt ? ((uint64_t)max_rtt * c->time_thresh_num) / 8u : 0;
        int k;
        if (max_rtt && loss_delay < 5u) loss_delay = 5u;
        for (k = 0; k < c->ninflight; k++) {
            inflight_ent *e = &c->inflight[k];
            uint32_t pn_gap;
            uint64_t age;
            int is_lost = 0;
            if (e->acked || e->lost_marked) continue;
            if (c->xfer_fin_done && e->sid == VLINK_XFER_STREAM) continue;
            if (largest <= e->pn) continue;
            pn_gap = largest - e->pn;
            age = now >= e->sent_ms ? now - e->sent_ms : 0;
            if (e->sid == VLINK_CONTROL_STREAM) {
                /* Lane C is latency-critical: 1-packet gap by default, widening
                 * dynamically only if Lane C itself sees spurious retransmits. */
                uint64_t ctrl_age = c->ctrl_pkt_thresh > 1u ? loss_delay : (c->srtt ? c->srtt / 2u : 0u);
                if (pn_gap >= c->ctrl_pkt_thresh && age >= ctrl_age) is_lost = 1;
                else if (loss_delay > 0 && age >= loss_delay) is_lost = 1;
            } else {
                /* Bulk: RFC 9002 packet threshold (adaptive >=3) OR time threshold. */
                uint64_t min_age = c->pkt_thresh > 3u ? loss_delay : (c->srtt ? c->srtt / 2u : 0u);
                if (pn_gap >= c->pkt_thresh && age >= min_age) is_lost = 1;
                else if (loss_delay > 0 && age >= loss_delay) is_lost = 1;
            }
            if (is_lost) {
                e->lost_marked = 1;
                if (e->path < 4) c->win_lost[e->path]++;
                c->dbg_marked++;
                c->retx_pending = 1;
            }
        }
    }
}

/* ---- public ---- */

static void build_prologue(uint8_t out[57], uint8_t mode, uint64_t cid_i, uint64_t cid_r) {
    static const uint8_t probe[20] = {'P', 'L', 'V', '2', 0, 0, 0, 0, 0, 0,
                                      0,   0,   0xff, 0xff, 0xff, 0xff, 0, 0, 0, 3};
    memcpy(out, probe, 20);
    memcpy(out + 20, probe, 20);
    out[40] = mode;
    put_be64(out + 41, cid_i);
    put_be64(out + 49, cid_r);
}

static vlink_conn *conn_alloc(int role, uint64_t local_cid, uint64_t peer_cid, uint32_t mtu) {
    vlink_conn *c = (vlink_conn *)calloc(1, sizeof *c);
    if (!c) return NULL;
    c->role = role;
    c->state = VLINK_CONN_CONNECTING;
    c->local_cid = local_cid;
    c->peer_cid = peer_cid;
    c->path_ids[0] = 0;
    c->npaths = 1;
    c->active_path = 0;
    c->tx_path = 0;
    c->path_validated[0] = 1;
    c->mtu = mtu ? mtu : VLINK_MAX_PACKET;
    c->snd_max = VLINK_INITIAL_MAX_DATA;
    c->rcv_max = VLINK_INITIAL_MAX_DATA;
    c->conn_win = VLINK_INITIAL_MAX_DATA;
    c->max_stream_win = VL_MUX_MAX_WINDOW;
    c->max_conn_win = VLINK_MAX_CONN_WINDOW;
    c->mux_mem_cap = VLINK_CONN_MUX_MEM_CAP;
    c->rto = RTO_INIT;
    c->pkt_thresh = 3u;
    c->ctrl_pkt_thresh = 1u;
    c->time_thresh_num = 9u;
    vlink_cc_init(&c->cc, c->mtu > 64 ? c->mtu - 64 : 512);
    vlink_cc_configure(&c->cc, 80, 6554);
    /* Carrier selection happens after allocation. Keep SSCP until an ACK on
     * an unreliable path promotes this connection to BBRv2. */
    vlink_pacer_init(&c->pacer);
    vbuf_init(&c->tx);
    vbuf_init(&c->fx);
    return c;
}

vlink_conn *vlink_conn_new(int role, uint64_t local_cid, uint64_t peer_cid, uint32_t mtu) {
    vlink_conn *c = conn_alloc(role, local_cid, peer_cid, mtu);
    if (!c) return NULL;
    c->connect_pending = role == VLINK_ROLE_DIALER;
    c->peer_cid_known = role == VLINK_ROLE_DIALER;
    return c;
}

vlink_conn *vlink_conn_new_secure(int role, uint64_t local_cid, uint64_t peer_cid, uint32_t mtu,
                                  const uint8_t s_priv[32], const uint8_t *psk, uint8_t mode,
                                  const char *name, vlink_conn_rand_fn rng, void *rng_ctx) {
    vlink_conn *c = conn_alloc(role, local_cid, peer_cid, mtu);
    uint8_t prologue[57];
    uint64_t cid_i = role == VLINK_ROLE_DIALER ? local_cid : peer_cid;
    uint64_t cid_r = role == VLINK_ROLE_DIALER ? peer_cid : local_cid;

    if (!c || !s_priv) {
        free(c);
        return NULL;
    }
    c->hs_active = 1;
    c->hs_started = role == VLINK_ROLE_ACCEPTOR;
    c->rng = rng;
    c->rng_ctx = rng_ctx;
    c->hs_mode = mode;
    c->peer_cid_known = 1;
    memcpy(c->s_priv, s_priv, 32);
    if (psk) memcpy(c->psk, psk, 32);
    snprintf(c->name, sizeof c->name, "%s", name ? name : "");
    build_prologue(prologue, mode, cid_i, cid_r);
    vnoise_init(&c->hs, role == VLINK_ROLE_DIALER, s_priv, psk, prologue, sizeof prologue, NULL);
    return c;
}

void vlink_conn_begin_handshake(vlink_conn *c) { c->hs_started = 1; }

int vlink_conn_handshake_done(const vlink_conn *c) {
    return c->hs_active ? c->hs_done : 1;
}

int vlink_conn_is_secure(const vlink_conn *c) { return c->hs_active; }

const uint8_t *vlink_conn_peer_static(const vlink_conn *c) {
    return c->have_peer_static ? c->peer_static : NULL;
}

uint8_t vlink_conn_mode(const vlink_conn *c) { return c->hs_mode; }

void vlink_conn_handshake_hash(const vlink_conn *c, uint8_t out[64]) {
    memcpy(out, c->hs_hash, 64);
}

void vlink_conn_free(vlink_conn *c) {
    int i;
    if (!c) return;
    wipe_keys(c);
    for (i = 0; i < c->nooo; i++) free(c->ooo[i].data);
    for (i = 0; i < c->ntxd; i++) free(c->txd[i].data);
    for (i = 0; i < c->nrxd; i++) free(c->rxd[i].data);
    for (unsigned slot = 0; slot < VL_MUX_SLOTS; ++slot) vl_mux_release(&c->mux[slot]);
    free(c->inflight);
    free(c->sbuf);
    free(c->xsbuf);
    free(c->xrbuf);
    free(c->rbuf);
    free(c->hello);
    free(c->hs_last);
    vbuf_free(&c->tx);
    vbuf_free(&c->fx);
    free(c);
}

void vlink_conn_set_reliable(vlink_conn *c, int on) {
    if (!c) return;
    if (on) vlink_cc_set_algo(&c->cc, VLINK_CC_ALGO_SSCP, 0);
    c->reliable = on ? 1 : 0;
    c->reliable_path = -1;
    c->xfer_window = on ? (4u << 20) : (1u << 20);
    c->xfer_win_at = c->xfer_read;
}

void vlink_conn_set_reliable_path(vlink_conn *c, int on, int path_index) {
    if (c && (!c->reliable || c->reliable_path != path_index)) {
        c->win_at = 0;
        memset(c->win_sent, 0, sizeof c->win_sent);
        memset(c->win_acked, 0, sizeof c->win_acked);
        memset(c->win_lost, 0, sizeof c->win_lost);
    }
    if (!c) return;
    c->reliable = on ? 1 : 0;
    c->reliable_path = path_index;
    /* Only switch away from UDP BBRv2 if the active tx_path is actually the reliable carrier. */
    if (conn_reliable(c)) vlink_cc_set_algo(&c->cc, VLINK_CC_ALGO_SSCP, 0);
    if (on) {
        c->xfer_window = 4u << 20;
        c->xfer_win_at = c->xfer_read;
    }
}

/* Reliability applies to the path actually in use, so a session with both a UDP
 * path and a TCP carrier only bypasses the congestion controller while it is
 * sending on the TCP carrier. */
static int conn_reliable(const vlink_conn *c) {
    if (!c->reliable) return 0;
    if (c->reliable_path < 0) return 1;
    return c->tx_path == c->reliable_path;
}

static int add_carrier_path(vlink_conn *c, uint32_t id, int validated) {
    int i;
    if (!c) return -1;
    i = path_index(c, id);
    if (i < 0) {
        if (c->npaths >= 4) return -1;
        i = c->npaths++;
        c->path_ids[i] = id;
    }
    reset_sample(c, i);
    c->path_validated[i] = validated;
    if (id == VLINK_PATH_TCP_ID && c->tcp_resp_pending) {
        c->resp_pending |= 1u << i;
        c->resp_data[i] = c->tcp_resp_data;
        c->tcp_resp_pending = 0;
    }
    c->path_srtt[i] = 0;
    c->path_challenge[i] = 0;
    c->path_probe_at[i] = 0;
    c->path_probe_tries[i] = 0;
    return 0;
}

int vlink_conn_path_add_trusted(vlink_conn *c, uint32_t id) { return add_carrier_path(c, id, 1); }
int vlink_conn_path_add_pending(vlink_conn *c, uint32_t id) { return add_carrier_path(c, id, 0); }

static void cc_on_lost(vlink_conn *c) {
    if (!conn_reliable(c)) vlink_cc_on_lost(&c->cc, 1);
}

void vlink_conn_ping(vlink_conn *c) {
    if (c) c->ping_pending = 1;
}

int vlink_conn_state(const vlink_conn *c) { return c->state; }
uint64_t vlink_conn_local_cid(const vlink_conn *c) { return c->local_cid; }
uint64_t vlink_conn_peer_cid(const vlink_conn *c) { return c->peer_cid; }

void vlink_conn_set_peer_cid(vlink_conn *c, uint64_t cid) {
    c->peer_cid = cid;
    c->peer_cid_known = 1;
}

/* A message must enter the send buffer atomically: queueing the header and the
 * payload separately can desynchronise the peer's framing when the second
 * write is refused by the flow-control window. */
const char *vlink_conn_queue_msg(vlink_conn *c, uint8_t type, const void *payload, size_t len) {
    size_t total = len + 5;
    uint8_t *p;

    if (c->state != VLINK_CONN_OPEN) return k_closed;
    if (len > 0xffffffffu - 1) return "bad-request";
    if (queued_end(c) + total > c->snd_max) {
        c->blocked = 1;
        return k_busy;
    }
    if (sbuf_reserve(c, total) != 0) return k_busy;
    p = c->sbuf + c->slen;
    p[0] = (uint8_t)((len + 1) >> 24);
    p[1] = (uint8_t)((len + 1) >> 16);
    p[2] = (uint8_t)((len + 1) >> 8);
    p[3] = (uint8_t)(len + 1);
    p[4] = type;
    if (len) memcpy(p + 5, payload, len);
    c->slen += total;
    return NULL;
}

void vlink_conn_set_mux_mem_cap(vlink_conn *c, size_t max_bytes) {
    if (!c) return;
    /* Must fit at least 1 full-duplex initial stream: tx(64K) + rx(64K) + rx_present(8K) = 136 KiB */
    size_t min_cap = (size_t)(VL_MUX_INITIAL_WINDOW * 2u) + (size_t)(VL_MUX_INITIAL_WINDOW >> 3);
    if (max_bytes < min_cap) max_bytes = min_cap;
    if (max_bytes > VLINK_CONN_MUX_MEM_CAP) max_bytes = VLINK_CONN_MUX_MEM_CAP;
    c->mux_mem_cap = max_bytes;
}

void vlink_conn_set_flow_caps(vlink_conn *c, uint32_t max_stream_win, uint32_t max_conn_win) {
    if (!c) return;
    /* Round max_stream_win down to power of 2 in [VL_MUX_INITIAL_WINDOW, VL_MUX_MAX_WINDOW] */
    uint32_t sw = VL_MUX_INITIAL_WINDOW;
    while (sw < VL_MUX_MAX_WINDOW && (sw << 1) <= max_stream_win) sw <<= 1;
    uint32_t cw = max_conn_win < VL_MUX_INITIAL_WINDOW ? VL_MUX_INITIAL_WINDOW : max_conn_win;
    if (cw > VLINK_MAX_CONN_WINDOW) cw = VLINK_MAX_CONN_WINDOW;
    c->max_stream_win = sw;
    c->max_conn_win = cw;
    /* Shrink initial conn_win / rcv_max before any data has been read (makes low_memory 256 KiB real!) */
    if (c->ctrl_read == 0 && cw < c->conn_win) {
        c->conn_win = cw;
        c->rcv_max = cw;
    }
    for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
        if (c->mux[i].sid && c->mux[i].rx_cap <= sw) {
            c->mux[i].rx_max_win = sw;
        }
    }
}

vl_mux *vl_mux_open(vlink_conn *c, uint32_t sid) {
    if (sid < VL_MUX_FIRST || sid <= c->mux_last[sid & 1u]) return NULL;
    for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
        vl_mux *s = &c->mux[i];
        if (s->sid) continue;
        s->owner = c;
        s->weight = 1;
        s->peer_max = VL_MUX_INITIAL_WINDOW;
        s->rx_cap = VL_MUX_INITIAL_WINDOW;
        s->rx_max_win = c->max_stream_win ? c->max_stream_win : VL_MUX_INITIAL_WINDOW;
        s->advertised_max = VL_MUX_INITIAL_WINDOW;
        c->mux_last[sid & 1u] = s->sid = sid;
        return s;
    }
    return NULL;
}

void vl_mux_set_weight(vl_mux *s, uint8_t weight) {
    if (!s || !s->sid) return;
    if (weight < 1u) weight = 1u;
    if (weight > 8u) weight = 8u;
    s->weight = weight;
}

void vl_mux_release(vl_mux *s) {
    if (!s->sid) return;
    vlink_conn *c = s->owner;
    for (int i = 0; i < c->ninflight; ++i)
        if (c->inflight[i].sid == s->sid) c->inflight[i].acked = 1;
    c->send_credit[SEND_MUX + (s - c->mux)] = 0;
    if (s->tx && c->mux_mem_used >= s->tx_cap) c->mux_mem_used -= s->tx_cap;
    if (s->rx_data) {
        size_t rx_bytes = (size_t)s->rx_cap + (size_t)(s->rx_cap >> 3);
        c->mux_mem_used = c->mux_mem_used >= rx_bytes ? c->mux_mem_used - rx_bytes : 0;
    }
    free(s->tx);
    free(s->rx_data);
    free(s->rx_present);
    *s = (vl_mux){0};
}

static int mux_tx_grow(vl_mux *s, uint32_t min_cap) {
    vlink_conn *c = s->owner;
    uint32_t limit = (c && c->max_stream_win) ? c->max_stream_win : VL_MUX_MAX_WINDOW;
    uint32_t cap = s->tx_cap ? s->tx_cap : VL_MUX_INITIAL_WINDOW;
    while (cap < min_cap && cap < limit) cap <<= 1;
    if (cap < min_cap) return -1;
    if (s->tx && cap == s->tx_cap) return 0;
    size_t old_bytes = s->tx ? (size_t)s->tx_cap : 0u;
    size_t delta = (size_t)cap > old_bytes ? (size_t)cap - old_bytes : 0u;
    if (c && c->mux_mem_used + delta > c->mux_mem_cap) return -1;
    uint8_t *ntx = (uint8_t *)malloc(cap);
    if (!ntx) return -1;
    if (s->tx && s->written > s->acked) {
        uint32_t old_mask = s->tx_cap - 1u;
        uint32_t new_mask = cap - 1u;
        for (uint64_t pos = s->acked; pos < s->written; ++pos) {
            ntx[pos & new_mask] = s->tx[pos & old_mask];
        }
    }
    free(s->tx);
    s->tx = ntx;
    s->tx_cap = cap;
    if (c) c->mux_mem_used += delta;
    return 0;
}

static int mux_rx_present_at(const uint8_t *present, uint32_t mask, uint64_t off) {
    size_t i = (size_t)(off & mask);
    return (present[i >> 3] & (uint8_t)(1u << (i & 7u))) != 0;
}

static int mux_rx_grow(vl_mux *s, uint32_t target_cap) {
    vlink_conn *c = s->owner;
    if (target_cap > s->rx_max_win) target_cap = s->rx_max_win;
    if (target_cap <= s->rx_cap || (target_cap & (target_cap - 1u)) != 0) return -1;
    size_t new_bytes = (size_t)target_cap + (size_t)(target_cap >> 3);
    size_t old_bytes = s->rx_data ? ((size_t)s->rx_cap + (size_t)(s->rx_cap >> 3)) : 0u;
    size_t delta = new_bytes > old_bytes ? new_bytes - old_bytes : 0u;
    if (c && c->mux_mem_used + delta > c->mux_mem_cap) return -1;
    if (!s->rx_data) {
        s->rx_cap = target_cap;
        return 0;
    }
    uint8_t *ndata = (uint8_t *)calloc(1, target_cap);
    uint8_t *npres = (uint8_t *)calloc(1, target_cap >> 3);
    if (!ndata || !npres) {
        free(ndata);
        free(npres);
        return -1;
    }
    uint32_t old_mask = s->rx_cap - 1u;
    uint32_t new_mask = target_cap - 1u;
    for (uint64_t pos = s->consumed; pos < s->highest; ++pos) {
        if (mux_rx_present_at(s->rx_present, old_mask, pos)) {
            size_t oi = (size_t)(pos & old_mask);
            size_t ni = (size_t)(pos & new_mask);
            ndata[ni] = s->rx_data[oi];
            npres[ni >> 3] |= (uint8_t)(1u << (ni & 7u));
        }
    }
    free(s->rx_data);
    free(s->rx_present);
    s->rx_data = ndata;
    s->rx_present = npres;
    s->rx_cap = target_cap;
    if (c) c->mux_mem_used += delta;
    return 0;
}

static uint64_t mux_target_max(const vl_mux *s) {
    if (s->consumed >= VLINK_VARINT_MAX || s->rx_cap >= VLINK_VARINT_MAX - s->consumed)
        return VLINK_VARINT_MAX;
    return s->consumed + s->rx_cap;
}

/* Integrating queue depth needs no per-write timestamps or sample buffer. */
static uint64_t mux_area(const vl_mux *s, uint64_t now) {
    uint64_t bytes = s->written - s->sent;
    if (!bytes || now <= s->queue_at) return s->queue_byte_ms;
    uint64_t dt = now - s->queue_at;
    if (dt > (UINT64_MAX - s->queue_byte_ms) / bytes) return UINT64_MAX;
    return s->queue_byte_ms + dt * bytes;
}

static void mux_sample(vl_mux *s, uint64_t now) {
    s->queue_byte_ms = mux_area(s, now);
    if (now > s->queue_at) s->queue_at = now;
}

static uint32_t mux_space(const vl_mux *s) {
    if (s->finishing) return 0;
    uint64_t peer_rem = s->peer_max > s->written ? s->peer_max - s->written : 0;
    uint64_t unacked = s->written - s->acked;
    uint64_t local_rem = (uint64_t)VL_MUX_MAX_WINDOW > unacked ? (uint64_t)VL_MUX_MAX_WINDOW - unacked : 0;
    uint64_t sp = peer_rem < local_rem ? peer_rem : local_rem;
    return sp > UINT32_MAX ? UINT32_MAX : (uint32_t)sp;
}

void vl_mux_stats(const vl_mux *s, uint64_t now, vlink_stream_stats *out) {
    *out = (vlink_stream_stats){
        .struct_size = sizeof *out, .stream_id = s->sid, .write_space = mux_space(s),
        .written = s->written, .sent = s->sent, .acked = s->acked, .peer_read = s->peer_read,
        .received = s->contiguous, .consumed = s->consumed, .queue_byte_ms = mux_area(s, now),
        .window_blocks = s->window_blocks, .retransmits = s->retries
    };
}

const char *vl_mux_write(vl_mux *s, const void *data, size_t n, uint64_t now) {
    if (!s->sid || s->finishing) return k_closed;
    if (!n) return NULL;
    if (!data || n > VL_MUX_MAX_WINDOW || n > UINT64_MAX - s->written) return "bad-request";
    /* Respect both peer's advertised MAX_STREAM_DATA and local unacked retransmit buffer ceiling. */
    if (n > mux_space(s)) {
        s->window_blocks++;
        return k_busy;
    }
    uint64_t needed = (s->written - s->acked) + n;
    if (!s->tx || needed > s->tx_cap) {
        if (mux_tx_grow(s, (uint32_t)needed) != 0) return k_busy;
    }
    size_t pos = (size_t)(s->written & (s->tx_cap - 1u));
    size_t first = n < s->tx_cap - pos ? n : s->tx_cap - pos;
    memcpy(s->tx + pos, data, first);
    if (n > first) memcpy(s->tx, (const uint8_t *)data + first, n - first);
    mux_sample(s, now);
    s->written += n;
    return NULL;
}

static uint64_t mux_credit_due(const vl_mux *s) {
    if (!s->sid || s->final_known) return UINT64_MAX;
    if (mux_target_max(s) > s->advertised_max) return 0;
    return s->credit_retry ? s->credit_retry : UINT64_MAX;
}

void vl_mux_finish(vl_mux *s) { s->finishing = 1; }
int vl_mux_finished(const vl_mux *s) { return s->fin_acked && s->acked == s->written; }

static int mux_ready(const vl_mux *s) {
    return s->written > s->sent || (s->finishing && !s->fin_sent);
}

static int mux_receive(vl_mux *s, uint64_t off, const uint8_t *data, size_t n, int fin) {
    if (n > UINT64_MAX - off) return -1;
    uint64_t end = off + n;
    if (end > s->consumed && end - s->consumed > s->rx_cap) return -1;
    if ((s->final_known && end > s->highest) || (fin && end < s->highest)) return -1;
    if (end > s->highest) s->highest = end;
    if (fin) s->final_known = 1;
    if (!n || end <= s->consumed) return 0;
    if (!s->rx_data) {
        size_t rx_bytes = (size_t)s->rx_cap + (size_t)(s->rx_cap >> 3);
        if (s->owner && s->owner->mux_mem_used + rx_bytes > s->owner->mux_mem_cap) return -1;
        s->rx_data = (uint8_t *)calloc(1, s->rx_cap);
        s->rx_present = (uint8_t *)calloc(1, s->rx_cap >> 3);
        if (!s->rx_data || !s->rx_present) {
            free(s->rx_data); free(s->rx_present);
            s->rx_data = s->rx_present = NULL;
            return -1;
        }
        if (s->owner) s->owner->mux_mem_used += rx_bytes;
    }
    uint32_t mask = s->rx_cap - 1u;
    for (uint64_t pos = off < s->consumed ? s->consumed : off; pos < end; ++pos) {
        size_t i = (size_t)(pos & mask);
        if (mux_rx_present_at(s->rx_present, mask, pos)) {
            if (s->rx_data[i] != data[pos - off]) return -1;
            continue;
        }
        s->rx_data[i] = data[pos - off];
        s->rx_present[i >> 3] |= (uint8_t)(1u << (i & 7u));
    }
    while (s->contiguous < s->highest && mux_rx_present_at(s->rx_present, mask, s->contiguous))
        ++s->contiguous;
    return 0;
}

size_t vl_mux_read(vl_mux *s, void *dst, size_t cap) {
    size_t n = (size_t)(s->contiguous - s->consumed);
    if (n > cap) n = cap;
    if (!n || !dst) return 0;
    uint32_t mask = s->rx_cap - 1u;
    for (size_t j = 0; j < n; ++j) {
        size_t i = (size_t)((s->consumed + j) & mask);
        ((uint8_t *)dst)[j] = s->rx_data[i];
        s->rx_present[i >> 3] &= (uint8_t)~(1u << (i & 7u));
    }
    s->consumed += n;
    /* RTT-gated BDP auto-tuning: only double rx_cap when >=50% of current window is drained
     * within <= max(4 * srtt, 500 ms), preventing slow trickle connections from bloating RAM. */
    uint64_t now = s->owner ? s->owner->last_now_ms : 0;
    uint64_t srtt = (s->owner && s->owner->srtt) ? (uint64_t)s->owner->srtt : 50u;
    uint64_t epoch_budget = srtt * 4u > 500u ? srtt * 4u : 500u;
    if (now > 0 && s->rx_epoch_ms > 0 && now > s->rx_epoch_ms && (now - s->rx_epoch_ms) > epoch_budget) {
        s->rx_epoch_ms = now;
        s->rx_epoch_bytes = 0;
    }
    if (s->rx_epoch_ms == 0) s->rx_epoch_ms = now;
    s->rx_epoch_bytes += n;
    if (!s->final_known && s->rx_cap < s->rx_max_win && s->rx_epoch_bytes >= (uint64_t)(s->rx_cap >> 1)) {
        (void)mux_rx_grow(s, s->rx_cap << 1);
        /* Always reset epoch even on cap/OOM to prevent per-byte calloc thrashing */
        s->rx_epoch_bytes = 0;
        s->rx_epoch_ms = now;
    }
    return n;
}

int vl_mux_eof(const vl_mux *s) { return s->final_known && s->contiguous == s->highest; }
uint64_t vl_mux_consumed(const vl_mux *s) { return s->consumed; }
size_t vl_mux_available(const vl_mux *s) { return (size_t)(s->contiguous - s->consumed); }

/* Reserve the complete framed write before publishing any prefix. */
const char *vlink_conn_queue_channel(vlink_conn *c, uint8_t channel, const void *data, size_t len) {
    enum { chunk = 1000 };
    const uint8_t *src = (const uint8_t *)data;
    if (c->state != VLINK_CONN_OPEN || c->fin_queued) return k_closed;
    if (!len) return NULL;
    if (!data || len > VLINK_INITIAL_MAX_DATA) return "bad-request";
    size_t total = len + 6 * ((len + chunk - 1) / chunk);
    if (total > VLINK_INITIAL_MAX_DATA) return "bad-request";
    if (queued_end(c) + total > c->snd_max) {
        c->blocked = 1;
        return k_busy;
    }
    if (sbuf_reserve(c, total) != 0) return k_busy;
    uint8_t *dst = c->sbuf + c->slen;
    while (len) {
        size_t n = len < chunk ? len : chunk;
        dst[0] = dst[1] = 0;
        dst[2] = (uint8_t)((n + 2) >> 8);
        dst[3] = (uint8_t)(n + 2);
        dst[4] = VLINK_MSG_CHAN_DATA;
        dst[5] = channel;
        memcpy(dst + 6, src, n);
        dst += n + 6;
        src += n;
        len -= n;
    }
    c->slen += total;
    return NULL;
}

const char *vlink_conn_queue(vlink_conn *c, const void *buf, size_t len) {
    if (c->state == VLINK_CONN_CLOSED || c->fin_queued) return k_closed;
    if (len == 0) return NULL;
    if (queued_end(c) + len > c->snd_max) {
        /* Tell the peer we are window-blocked instead of just failing: it
         * answers with a fresh MAX_DATA, which survives a lost update. */
        c->blocked = 1;
        return k_busy;
    }
    if (sbuf_reserve(c, len) != 0) return k_busy;
    memcpy(c->sbuf + c->slen, buf, len);
    c->slen += len;
    return NULL;
}

const char *vlink_conn_send_dgram(vlink_conn *c, uint8_t lane, uint64_t coalesce_key,
                                  uint16_t ttl_ms, uint64_t now, const void *data, size_t len) {
    int i;

    if (c->state != VLINK_CONN_OPEN) return k_closed;
    if (lane != VLINK_LANE_REALTIME && lane != VLINK_LANE_TELEMETRY) return "bad-request";
    if (len > DGRAM_MAX) return "bad-request";
    if (len == 0) return NULL;

    if (coalesce_key != 0) {
        for (i = 0; i < c->ntxd; i++) {
            if (c->txd[i].lane == lane && c->txd[i].key == coalesce_key) {
                uint8_t *copy = (uint8_t *)malloc(len);
                if (!copy) return "busy";
                memcpy(copy, data, len);
                free(c->txd[i].data);
                c->txd[i].data = copy;
                c->txd[i].len = len;
                c->txd[i].seq = ++c->dseq[lane];
                /* Keep the original enqueue time so a repeatedly coalesced
                 * value still expires. */
                c->txd[i].ttl = ttl_ms;
                return NULL;
            }
        }
    }
    if (c->ntxd >= MAX_DGRAM) {
        /* Replace within the lane, unless its peer occupies every slot. */
        int oldest = -1;
        for (i = 0; i < c->ntxd; i++) {
            if (c->txd[i].lane == lane &&
                (oldest < 0 || c->txd[i].enq_ms < c->txd[oldest].enq_ms))
                oldest = i;
        }
        if (oldest < 0) oldest = 0;
        free(c->txd[oldest].data);
        memmove(&c->txd[oldest], &c->txd[oldest + 1],
                (size_t)(c->ntxd - oldest - 1) * sizeof c->txd[0]);
        c->ntxd--;
    }
    c->txd[c->ntxd].data = (uint8_t *)malloc(len);
    if (!c->txd[c->ntxd].data) return "busy";
    memcpy(c->txd[c->ntxd].data, data, len);
    c->txd[c->ntxd].lane = lane;
    c->txd[c->ntxd].len = len;
    c->txd[c->ntxd].seq = ++c->dseq[lane];
    c->txd[c->ntxd].ttl = ttl_ms;
    c->txd[c->ntxd].enq_ms = now;
    c->txd[c->ntxd].key = coalesce_key;
    c->txd[c->ntxd].enq_ms = now;
    c->ntxd++;
    return NULL;
}

static void pop_dgram(vlink_conn *c, int i) {
    free(c->rxd[i].data);
    memmove(&c->rxd[i], &c->rxd[i + 1], (size_t)(c->nrxd - i - 1) * sizeof c->rxd[0]);
    c->nrxd--;
}

size_t vlink_conn_recv_lane(vlink_conn *c, uint8_t lane, void *buf, size_t cap) {
    for (int i = 0; i < c->nrxd; i++) {
        if (c->rxd[i].lane != lane) continue;
        size_t n = c->rxd[i].len;
        if (n <= cap) {
            if (n) memcpy(buf, c->rxd[i].data, n);
            pop_dgram(c, i);
        }
        return n;
    }
    return SIZE_MAX;
}

size_t vlink_conn_recv_dgram(vlink_conn *c, uint8_t *lane, uint32_t *seq, void *buf, size_t cap) {
    size_t n;
    if (c->nrxd == 0) return 0;
    n = c->rxd[0].len < cap ? c->rxd[0].len : cap;
    memcpy(buf, c->rxd[0].data, n);
    if (lane) *lane = c->rxd[0].lane;
    if (seq) *seq = c->rxd[0].seq;
    pop_dgram(c, 0);
    return n;
}

static int xrbuf_reserve(vlink_conn *c, size_t extra) {
    size_t need = c->xrlen + extra;
    size_t cap;
    uint8_t *p;

    if (need <= c->xrcap) return 0;
    cap = c->xrcap ? c->xrcap : 4096;
    while (cap < need) {
        if (cap > SND_CAP) return -1;
        cap *= 2;
    }
    if (cap < need) return -1;
    p = (uint8_t *)realloc(c->xrbuf, cap);
    if (!p) return -1;
    c->xrbuf = p;
    c->xrcap = cap;
    return 0;
}

/* In-order only: a gap is ignored and the sender's retransmission fills it.
 * The transfer stream carries bulk bytes, so head-of-line recovery belongs to
 * the transport, not to a receive-side reorder table. */
/* A later transfer may already have frames buffered while the application was
 * still draining the previous one. Activate as soon as that is resolved. */
static void xfer_try_activate(vlink_conn *c) {
    int i;
    if (c->xfer_active || c->xrlen != 0 || !c->xfin_recv_known) return;
    for (i = 0; i < c->nooo; i++) {
        if (c->ooo[i].sid != VLINK_XFER_STREAM) continue;
        if (c->ooo[i].off < c->xfin_recv_off) continue; /* previous transfer */
        c->xfer_active = 1;
        c->xfin_recv = 0;
        c->xfin_recv_known = 0;
        drain_ooo(c);
        if (c->xfin_recv_known && c->xrcv_next >= c->xfin_recv_off) {
            c->xfin_recv = 1;
            c->xfin_count++;
            c->xfer_active = 0;
        }
        return;
    }
}

static int xfer_recv(vlink_conn *c, uint64_t off, uint8_t flags, const uint8_t *data,
                     size_t len) {
    uint64_t end = off + len;
    int fin = (flags & VLINK_STREAM_FIN) != 0;

    /* Enforce a hard flow-control ceiling so a misbehaving peer or slow reader
     * cannot grow the receive buffer without bound. Allow headroom for the
     * reliable-carrier initial window upgrade (up to VLINK_XFER_WINDOW_MAX). */
    {
        uint64_t win = c->xfer_window ? c->xfer_window : (1u << 20);
        uint64_t limit = c->xrcv_max;
        if (limit < c->xfer_read + win) limit = c->xfer_read + win;
        if (limit < c->xfer_read + VLINK_XFER_WINDOW_MAX)
            limit = c->xfer_read + VLINK_XFER_WINDOW_MAX;
        if (end > limit) {
            strncpy(c->close_reason, "flow-control", sizeof c->close_reason - 1);
            return -1;
        }
    }

    if (!c->xfer_active) {
        /* Offsets are monotonic across transfers, so every frame of a finished
         * transfer lies below its FIN offset and is dropped by the normal
         * "already delivered" check. A frame at or beyond that offset can only
         * belong to a new transfer — no signal needed, and a late duplicate can
         * never be mistaken for one. The application must have drained the
         * previous transfer first. */
        if (!c->xfin_recv_known) {
            c->xfer_active = 1; /* the very first transfer */
        } else if (off < c->xfin_recv_off) {
            return 0; /* late duplicate of the finished transfer */
        } else if (c->xrlen == 0) {
            c->xfer_active = 1;
            c->xfin_recv = 0;
            c->xfin_recv_known = 0;
        } else {
            /* The application has not drained the previous transfer yet. The
             * packet carrying this frame is already acknowledged, so dropping it
             * would lose the data: keep it (and its FIN flag) in the reorder
             * table and activate from vlink_conn_xfer_read once drained. */
            if (ooo_add(c, VLINK_XFER_STREAM, off, fin, data, len) != 0) return -1;
            return 0;
        }
    }
    if (fin) {
        c->xfin_recv_off = end;
        c->xfin_recv_known = 1;
    }
    if (end <= c->xrcv_next) {
        /* old */
    } else if (off <= c->xrcv_next) {
        size_t skip = (size_t)(c->xrcv_next - off);
        size_t take = len - skip;
        if (xrbuf_reserve(c, take) != 0) return -1;
        memcpy(c->xrbuf + c->xrlen, data + skip, take);
        c->xrlen += take;
        c->xrcv_next += take;
    } else {
        /* Reordered bulk data waits in the same table as control data. */
        if (ooo_add(c, VLINK_XFER_STREAM, off, fin, data, len) != 0) return -1;
    }
    drain_ooo(c);
    if (!c->xfin_recv && c->xfin_recv_known && c->xrcv_next >= c->xfin_recv_off) {
        c->xfin_recv = 1;
        c->xfin_count++;
    }
    if (c->xfin_recv) c->xfer_active = 0; /* receiver is done; bytes stay readable */
    return 0;
}

const char *vlink_conn_xfer_open(vlink_conn *c) {
    int i;
    if (!c || c->state != VLINK_CONN_OPEN) return k_closed;
    if (c->xfer_active || c->xrlen) return "busy";
    /* A new transfer reuses the buffer from offset 0: any unacknowledged
     * segment of the previous one must never be retransmitted from it. */
    for (i = 0; i < c->ninflight; i++) {
        if (c->inflight[i].sid == VLINK_XFER_STREAM) {
            c->inflight[i].acked = 1;
            c->inflight[i].lost_marked = 0;
        }
    }
    {
        int has_more = 0;
        int m;
        for (m = 0; m < c->ninflight; m++) {
            if (!c->inflight[m].acked && c->inflight[m].lost_marked) {
                has_more = 1;
                break;
            }
        }
        c->retx_pending = has_more;
    }
    /* Drop stale out-of-order segments of the previous transfer. */
    for (i = 0; i < c->nooo;) {
        if (c->ooo[i].sid == VLINK_XFER_STREAM) {
            free(c->ooo[i].data);
            memmove(&c->ooo[i], &c->ooo[i + 1], (size_t)(c->nooo - i - 1) * sizeof c->ooo[0]);
            c->nooo--;
        } else {
            i++;
        }
    }
    c->xfer_active = 1;
    c->xfer_fin_done = 0;
    /* Offsets keep growing across transfers (no reset to 0): that is what makes
     * a late duplicate of a finished transfer unambiguous. Rebase the send
     * buffer to the current send offset so the monotonic offsets stay
     * addressable. The receive side is reset by the peer's signal, not here. */
    c->xsbase = c->xsnd_nxt;
    c->xslen = 0;
    /* Send credit starts at the peer's advertised window, not at our buffer
     * capacity: sending more than the peer's initial window makes it close the
     * stream with a flow-control error. */
    if (c->xfer_window == 0) c->xfer_window = 1u << 20;
    c->xsnd_max = c->xsnd_nxt + c->xfer_window;
    c->xfin_queued = 0;
    c->xfin_sent = 0;
    c->xfin_acked = 0;
    c->xfin_off = 0;
    c->xrlen = 0;
    c->xfin_recv = 0;
    c->xfin_recv_known = 0;
    c->xfin_recv_off = 0;
    return NULL;
}

const char *vlink_conn_xfer_write(vlink_conn *c, const void *buf, size_t len) {
    if (!c || len == 0) return len ? k_closed : NULL;
    return xfer_write(c, buf, len);
}

const char *vlink_conn_xfer_finish(vlink_conn *c) {
    if (!c || !c->xfer_active) return "bad-request";
    c->xfin_queued = 1;
    c->xfin_off = queued_end_x(c);
    return NULL;
}

size_t vlink_conn_xfer_read(vlink_conn *c, void *buf, size_t cap) {
    size_t n;
    if (!c || c->xrlen == 0) return 0;
    n = c->xrlen < cap ? c->xrlen : cap;
    memcpy(buf, c->xrbuf, n);
    memmove(c->xrbuf, c->xrbuf + n, c->xrlen - n);
    c->xrlen -= n;
    c->xfer_read += n;
    if (c->xrlen == 0) xfer_try_activate(c);
    if (c->xfer_window == 0) c->xfer_window = 1u << 20;
    /* Autotune: the application drained at least half the window since the last
     * decision, so the window is not what limits the transfer — grow it. A slow
     * reader never reaches this and the window stays put. */
    if (c->xfer_read >= c->xfer_win_at + (c->xfer_window / 2u) &&
        c->xfer_window < VLINK_XFER_WINDOW_MAX) {
        uint32_t nw = c->xfer_window * 2u;
        if (nw > VLINK_XFER_WINDOW_MAX) nw = VLINK_XFER_WINDOW_MAX;
        if (nw < VLINK_XFER_WINDOW_MIN) nw = VLINK_XFER_WINDOW_MIN;
        c->xfer_window = nw;
        c->xfer_win_at = c->xfer_read;
    }
    /* Advertise more credit as the application drains the buffer. */
    if (c->xrcv_max - c->xfer_read < (c->xfer_window / 4u)) {
        c->xrcv_max = c->xfer_read + c->xfer_window;
        c->max_stream_pending = 1;
        c->max_stream_value = c->xrcv_max;
    }
    return n;
}

int vlink_conn_xfer_eof(const vlink_conn *c) { return c && c->xfin_recv; }
uint64_t vlink_conn_xfer_fin_count(const vlink_conn *c) { return c->xfin_count; }
size_t vlink_conn_xfer_buffered(const vlink_conn *c) { return c->xrlen; }
uint64_t vlink_conn_xfer_acked(const vlink_conn *c) { return c ? c->xsbase : 0; }
/* How many more bytes xfer_write will accept right now. */
size_t vlink_conn_xfer_space(const vlink_conn *c) {
    if (!c || !c->xfer_active || c->xfin_queued || c->xslen >= SND_CAP) return 0;
    uint64_t end = queued_end_x(c);
    if (end >= c->xsnd_max) return 0;
    uint64_t credit = c->xsnd_max - end;
    return credit < SND_CAP - c->xslen ? (size_t)credit : SND_CAP - c->xslen;
}
int vlink_conn_xfer_active(const vlink_conn *c) { return c && c->xfer_active; }
int vlink_conn_xfer_done(const vlink_conn *c) { return c && c->xfer_fin_done; }

size_t vlink_conn_read(vlink_conn *c, void *buf, size_t cap) {
    size_t n = c->rlen < cap ? c->rlen : cap;
    if (n == 0) return 0;
    memcpy(buf, c->rbuf, n);
    if (n < c->rlen) {
        memmove(c->rbuf, c->rbuf + n, c->rlen - n);
        c->rlen -= n;
    } else {
        c->rlen = 0;
    }
    c->ctrl_read += n;

    uint32_t cw = c->conn_win ? c->conn_win : VLINK_INITIAL_MAX_DATA;
    uint32_t max_cw = c->max_conn_win ? c->max_conn_win : VLINK_INITIAL_MAX_DATA;
    if (c->ctrl_read + cw > c->rcv_max + cw / 2u) {
        if (cw < max_cw) {
            cw <<= 1;
            if (cw > max_cw) cw = max_cw;
            c->conn_win = cw;
        }
        c->rcv_max = c->ctrl_read + cw;
        c->max_data_value = c->rcv_max;
        c->max_data_pending = 1;
    }
    return n;
}

const char *vlink_conn_finish(vlink_conn *c) {
    if (c->state == VLINK_CONN_CLOSED) return k_closed;
    if (c->fin_queued) return NULL;
    c->fin_queued = 1;
    c->fin_off = queued_end(c);
    return NULL;
}

int vlink_conn_eof(const vlink_conn *c) { return c->fin_recv && c->rlen == 0; }

uint16_t vlink_conn_close_code(const vlink_conn *c) { return c->close_code; }

void vlink_conn_close(vlink_conn *c, uint16_t code, const char *reason) {
    if (c->state == VLINK_CONN_CLOSED) return;
    c->state = VLINK_CONN_CLOSED;
    c->close_pending = 1;
    c->close_code = code;
    if (reason && reason != c->close_reason) {
        strncpy(c->close_reason, reason, sizeof c->close_reason - 1);
        c->close_reason[sizeof c->close_reason - 1] = 0;
    }
}

/* WireGuard-style sliding window: a replayed ciphertext must be dropped
 * before it reaches the frame processor (AEAD alone does not stop replay). */
/* Move the bitmap forward by `shift` packets (bit 0 is the newest packet). */
static void replay_shift(uint64_t *w, uint32_t shift) {
    uint32_t ws = shift / 64u;
    uint32_t bs = shift % 64u;
    int i;
    if (ws >= REPLAY_WORDS) {
        memset(w, 0, REPLAY_WORDS * sizeof *w);
        return;
    }
    for (i = (int)REPLAY_WORDS - 1; i >= 0; i--) {
        uint64_t v = 0;
        int src = i - (int)ws;
        if (src >= 0) v = w[src] << bs;
        if (bs && src - 1 >= 0) v |= w[src - 1] >> (64u - bs);
        w[i] = v;
    }
}

static int replay_accept(vlink_conn *c, int path, uint32_t pn) {
    uint32_t d;
    uint64_t *w;

    if (path < 0 || path >= 4) path = 0;
    w = c->rx_window[path];
    if (!c->rx_have[path]) {
        c->rx_have[path] = 1;
        c->rx_largest[path] = pn;
        memset(w, 0, REPLAY_WORDS * sizeof *w);
        w[0] = 1;
        return 1;
    }
    if (pn > c->rx_largest[path]) {
        replay_shift(w, pn - c->rx_largest[path]);
        w[0] |= 1;
        c->rx_largest[path] = pn;
        return 1;
    }
    d = c->rx_largest[path] - pn;
    if (d >= REPLAY_WORDS * 64u) return 0; /* too old */
    if (w[d / 64u] & (UINT64_C(1) << (d % 64u))) return 0; /* replay */
    w[d / 64u] |= (UINT64_C(1) << (d % 64u));
    return 1;
}

static int handshake_input(vlink_conn *c, uint64_t now, const vlink_packet *p) {
    vframe_iter it;
    uint8_t type;
    const uint8_t *pl;
    size_t plen;
    int expected = c->hs.step + 1;

    c->last_recv_ms = now;
    vframe_iter_init(&it, p->payload, p->payload_len);
    while (vframe_next(&it, &type, &pl, &plen) == 1) {
        uint8_t msg_no;
        const uint8_t *msg;
        size_t mlen;
        uint8_t payload[256];
        size_t out_len = 0;

        if (type == VLINK_FRAME_CONNECTION_CLOSE) {
            uint16_t code = 0;
            uint8_t scope = 0;
            const char *reason = NULL;
            size_t rlen = 0;
            char tmp[sizeof c->close_reason];
            size_t cn;
            (void)vframe_read_connection_close(pl, plen, &code, &scope, &reason, &rlen);
            cn = rlen < sizeof tmp - 1 ? rlen : sizeof tmp - 1;
            if (reason && cn) memcpy(tmp, reason, cn);
            tmp[cn] = 0;
            vlink_conn_close(c, code, cn ? tmp : "peer-closed");
            return 0;
        }
        if (type != VLINK_FRAME_HANDSHAKE) continue;
        if (plen < 1) {
            vlink_conn_close(c, 0x03, "bad-handshake");
            return -1;
        }
        msg_no = pl[0];
        msg = pl + 1;
        mlen = plen - 1;

        if (msg_no != (uint8_t)expected) {
            /* A duplicate of a message we already sent means our own last
             * message was lost: resend it on the next flush. */
            if (msg_no == (uint8_t)c->hs.step) c->hs_next_ms = 0;
            return 0;
        }
        /* Never consume our own flight, including while a race holds #3. */
        if ((c->role == VLINK_ROLE_DIALER) != (expected == 2)) return 0;
        if (vnoise_read(&c->hs, msg, mlen, payload, sizeof payload, &out_len) != 0) {
            vlink_conn_close(c, 0x06, "handshake-failed");
            return -1;
        }
        c->pkts_recv++;
        c->hs_next_ms = 0; /* we have news: our next message may go at once */
        if (c->hs.step == 3) {
            int sp = vnoise_split(&c->hs, &c->send_c, &c->recv_c);
            if (sp != 0) {
                vlink_conn_close(c, 0x06, "handshake-failed");
                return -1;
            }
            c->hs_done = 1;
            c->tag_len = 16;
            c->state = VLINK_CONN_OPEN;
            c->hs_next_ms = 0;
            memcpy(c->hs_hash, c->hs.h, 64);
            if (c->hs.have_rs) {
                memcpy(c->peer_static, c->hs.rs, 32);
                c->have_peer_static = 1;
            }
            wipe_handshake(c);
        }
        return 0;
    }
    return 0;
}

int vlink_conn_input(vlink_conn *c, uint64_t now, const uint8_t *pkt, size_t len) {
    vlink_packet p;
    vframe_iter it;
    uint8_t type;
    const uint8_t *payload;
    size_t plen;
    const uint8_t *frames;
    size_t flen;
    uint8_t plain[VLINK_MAX_PACKET];

    /* This verdict belongs to this input only, including early returns. */
    c->last_rx_ok = 0;
    if (c->state == VLINK_CONN_CLOSED) return 0;
    if (vpacket_parse(pkt, len, (c->hs_active && c->hs_done) ? c->tag_len : 0, &p) != 0) return 0;
    if (p.dcid != c->local_cid) {
        return 0;
    }

    if (c->hs_active && !c->hs_done) {
        if (p.kind != VLINK_PKT_INITIAL) return 0;
        return handshake_input(c, now, &p);
    }

    if (p.kind == VLINK_PKT_INITIAL && !c->hs_active) {
        /* Plaintext engine only: the first packet bootstraps the peer CID. */
        if (c->state != VLINK_CONN_CONNECTING) return 0;
        if (!c->peer_cid_known && p.scid != 0) vlink_conn_set_peer_cid(c, p.scid);
    } else if (p.kind != VLINK_PKT_SHORT) {
        return 0;
    }

    c->pkts_recv++;
    c->bytes_received += len;
    c->last_recv_ms = now;

    c->last_rx_path = p.has_path ? path_index(c, p.path_id) : 0;
    if (c->last_rx_path < 0) c->last_rx_path = 0;

    if (c->hs_active) {
        size_t pn_out = 0;
        /* The parser already removed the tag from payload_len; hand the AEAD
         * the whole ciphertext including it. */
        if (vnoise_open(&c->recv_c, p.pn, pkt, p.hdr_len, p.payload,
                        p.payload_len + c->tag_len, plain, sizeof plain, &pn_out) != 0) {
            /* Undecryptable packets are dropped individually, but a flood of
             * them is an attack: give up after a bounded number. */
            /* A relay is not the peer. Its invalid envelopes cannot consume
             * the direct session's authentication failure budget. */
            if (!(p.has_path && p.path_id == VLINK_PATH_RELAY_ID) &&
                (c->last_rx_path || c->path_validated[0]) && ++c->rx_auth_fail > 32)
                vlink_conn_close(c, 0x06, "auth-failed");
            return 0;
        }
        if (!replay_accept(c, p.has_path ? path_index(c, p.path_id) : 0, p.pn))
            return 0; /* replayed or too old */
        c->last_rx_ok = 1;
        frames = plain;
        flen = pn_out;
    } else {
        if (c->state == VLINK_CONN_CONNECTING) {
            c->state = VLINK_CONN_OPEN;
            c->connect_pending = 0;
        }
        frames = p.payload;
        flen = p.payload_len;
    }

    /* Only ack-eliciting frames trigger an ACK: ACKing a pure ACK sets up an
     * endless ACK ping-pong at one packet per RTT. */
    {
        int eliciting = 0;
    vframe_iter_init(&it, frames, flen);
    while (vframe_next(&it, &type, &payload, &plen) == 1) {
        if (type != VLINK_FRAME_ACK && type != VLINK_FRAME_PADDING) eliciting = 1;
        switch (type) {
        case VLINK_FRAME_PATH_ADD: {
            uint32_t id = 0;
            if (plen >= 4) {
                id = ((uint32_t)payload[0] << 24) | ((uint32_t)payload[1] << 16) |
                     ((uint32_t)payload[2] << 8) | payload[3];
                (void)vlink_conn_path_add(c, id);
            }
            break;
        }
        case VLINK_FRAME_PATH_STATUS: {
            uint32_t id = 0;
            uint8_t stt = 0;
            if (plen >= 5) {
                int q;
                id = ((uint32_t)payload[0] << 24) | ((uint32_t)payload[1] << 16) |
                     ((uint32_t)payload[2] << 8) | payload[3];
                stt = payload[4];
                q = path_index(c, id);
                if (q >= 0 && (stt == 3 || stt == 0)) {
                    reset_sample(c, q);
                    c->probe_pending &= ~(1u << q);
                    c->path_validated[q] = 0;
                    c->path_probe_at[q] = 0;
                    if (c->active_path == q) {
                        c->active_path = 0;
                        c->tx_path = 0;
                    }
                }
            }
            break;
        }
        case VLINK_FRAME_PATH_CHALLENGE: {
            uint64_t d = 0;
            if (plen == 8) {
                int k;
                for (k = 0; k < 8; k++) d = (d << 8) | payload[k];
                int idx = p.has_path ? path_index(c, p.path_id) : 0;
                if (idx >= 0) {
                    /* A relay challenge and a direct one can arrive in one poll.
                     * Neither relay nor disabled path zero can be admitted on
                     * inbound traffic alone. */
                    c->resp_data[idx] = d;
                    c->resp_pending |= 1u << idx;
                    if (idx && p.path_id != VLINK_PATH_RELAY_ID) c->path_validated[idx] = 1;
                } else if (p.path_id == VLINK_PATH_TCP_ID) {
                    /* First frame on an incoming TCP carrier: node binds its
                     * slot only after this input has authenticated. */
                    c->tcp_resp_pending = 1;
                    c->tcp_resp_data = d;
                }
            }
            break;
        }
        case VLINK_FRAME_PATH_RESPONSE: {
            uint64_t d = 0;
            if (plen == 8) {
                int k;
                for (k = 0; k < 8; k++) d = (d << 8) | payload[k];
                int idx = p.has_path ? path_index(c, p.path_id) : 0;
                if (idx >= 0 && d == c->path_challenge[idx] &&
                    (c->activity ? (c->measuring & (1u << idx)) : c->path_probe_at[idx] != 0) &&
                    now >= c->path_probe_at[idx]) {
                    c->path_validated[idx] = 1;
                    c->path_srtt[idx] = (uint32_t)(now - c->path_probe_at[idx]);
                    c->path_ok_at[idx] = now;
                    if (c->path_probe_ok_streak[idx] < 255u) c->path_probe_ok_streak[idx]++;
                    if (c->activity) {
                        c->measuring &= ~(1u << idx);
                        sample_reply(c, idx, now);
                        c->probe_due[idx] = now + probe_interval(c);
                        break;
                    }
                    /* Same 25 ms / 15% hysteresis as the policy engine, and
                     * never switch to an unmeasured path. When a reliable
                     * carrier is configured the carrier policy owns the active
                     * path (it decides on loss, not on a lower srtt that a
                     * lossy path can still show), and a path under backoff is
                     * never chosen. */
                    if (c->path_ids[c->active_path] != VLINK_PATH_RELAY_ID &&
                        c->path_ids[idx] != VLINK_PATH_RELAY_ID && idx != c->active_path && c->path_srtt[idx] > 0 &&
                        !(c->reliable && c->reliable_path >= 0) &&
                        now >= c->path_backoff_until[idx]) {
                        uint32_t cur = c->path_srtt[c->active_path];
                        uint32_t candidate = c->path_srtt[idx];
                        int better = !cur || (candidate < cur &&
                            (cur - candidate > 25 || (uint64_t)(cur - candidate) * 100 > (uint64_t)cur * 15));
                        if (better) {
                            c->active_path = idx;
                            c->tx_path = idx;
                        }
                    }
                }
            }
            break;
        }
        case VLINK_FRAME_ACK: {
            uint64_t largest = 0;
            uint64_t delay = 0;
            vlink_ack_range ranges[32];
            size_t count = 0;
            if (vframe_read_ack(payload, plen, &largest, &delay, ranges, 32, &count) == 0 &&
                largest <= UINT32_MAX) {
                handle_ack(c, now, (uint32_t)largest, ranges, count);
            }
            break;
        }
        case VLINK_FRAME_MAX_STREAM_DATA: {
            uint64_t sid = 0;
            uint64_t v = 0;
            if (vframe_read_max_stream_data(payload, plen, &sid, &v)) break;
            if (sid == VLINK_XFER_STREAM && v > c->xsnd_max) {
                c->xsnd_max = v;
            } else if (sid >= VL_MUX_FIRST && sid <= UINT32_MAX) {
                int slot = mux_slot(c, (uint32_t)sid);
                if (slot < 0) break;
                vl_mux *s = &c->mux[slot];
                /* Absolute QUIC MAX_STREAM_DATA: compatible across ANY peer window size (64K..2M+)! */
                if (v > s->peer_max) {
                    s->peer_max = v;
                    if (v > VL_MUX_INITIAL_WINDOW) {
                        uint64_t est = v - VL_MUX_INITIAL_WINDOW;
                        if (est > s->acked) est = s->acked;
                        if (est > s->peer_read) s->peer_read = est;
                    }
                }
            }
            break;
        }
        case VLINK_FRAME_MAX_DATA: {
            uint64_t v = 0;
            if (vlink_varint_read(payload, plen, &v, NULL) == 0 && v > c->snd_max) {
                c->snd_max = v;
            }
            break;
        }
        case VLINK_FRAME_DATA_BLOCKED: {
            /* The peer is out of window: re-advertise ours now, which also
             * recovers a MAX_DATA that was lost in flight. */
            c->max_data_value = c->rcv_max;
            c->max_data_pending = 1;
            break;
        }
        case VLINK_FRAME_DATAGRAM: {
            uint8_t lane = 0;
            uint32_t seq = 0;
            uint16_t ttl = 0;
            const uint8_t *d = NULL;
            size_t dl = 0;
            if (vframe_read_datagram(payload, plen, &lane, &seq, &ttl, &d, &dl) == 0 &&
                (lane == VLINK_LANE_REALTIME || lane == VLINK_LANE_TELEMETRY) && dl > 0 &&
                dl <= DGRAM_MAX) {
                if (c->rhave[lane] && (int32_t)(seq - c->rlast[lane]) <= 0)
                    break; /* stale or duplicate (wrap-safe) */
                c->rlast[lane] = seq;
                c->rhave[lane] = 1;
                if (c->nrxd < MAX_DGRAM) {
                    c->rxd[c->nrxd].data = (uint8_t *)malloc(dl);
                    if (c->rxd[c->nrxd].data) {
                        memcpy(c->rxd[c->nrxd].data, d, dl);
                        c->rxd[c->nrxd].len = dl;
                        c->rxd[c->nrxd].lane = lane;
                        c->rxd[c->nrxd].seq = seq;
                        c->rxd[c->nrxd].ttl = ttl;
                        c->nrxd++;
                    }
                }
            }
            break;
        }
        case VLINK_FRAME_STREAM: {
            uint64_t sid = 0;
            uint64_t off = 0;
            uint8_t flags = 0;
            const uint8_t *data = NULL;
            size_t dlen = 0;
            if (vframe_read_stream(payload, plen, &sid, &off, &flags, &data, &dlen) != 0) {
                vlink_conn_close(c, 0x03, "bad-stream");
                return -1;
            }
            if (sid == VLINK_XFER_STREAM) {
                if (xfer_recv(c, off, flags, data, dlen) != 0) {
                    vlink_conn_close(c, 0x04, "xfer");
                    return -1;
                }
                break;
            }
            if (sid >= VL_MUX_FIRST && sid <= c->mux_last[sid & 1u]) {
                /* Late packets for a retired stream are harmless. Never
                 * allocate a stream based on unauthorised incoming data. */
                for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
                    vl_mux *s = &c->mux[i];
                    if (s->sid != sid) continue;
                    if (mux_receive(s, off, data, dlen, flags & VLINK_STREAM_FIN)) {
                        vlink_conn_close(c, 0x04, "mux-recv");
                        return -1;
                    }
                    break;
                }
                break;
            }
            if (sid != VLINK_CONTROL_STREAM) {
                vlink_conn_close(c, 0x04, "bad-sid");
                return -1;
            }
            if (recv_stream(c, off, flags, data, dlen) != 0) {
                vlink_conn_close(c, 0x04, c->close_reason[0] ? c->close_reason : "recv");
                return -1;
            }
            break;
        }
        case VLINK_FRAME_RESET_STREAM: {
            uint64_t sid = 0;
            uint64_t code = 0;
            const char *reason = NULL;
            size_t rlen = 0;
            (void)vframe_read_reset_stream(payload, plen, &sid, &code, &reason, &rlen);
            (void)code;
            (void)reason;
            if (sid == VLINK_XFER_STREAM) {
                /* A cancelled transfer is stream-level: keep the session. */
                int k;
                for (k = 0; k < c->ninflight; k++) {
                    if (c->inflight[k].sid == VLINK_XFER_STREAM) {
                        c->inflight[k].acked = 1;
                        c->inflight[k].lost_marked = 0;
                    }
                }
                {
        int has_more = 0;
        int m;
        for (m = 0; m < c->ninflight; m++) {
            if (!c->inflight[m].acked && c->inflight[m].lost_marked) {
                has_more = 1;
                break;
            }
        }
        c->retx_pending = has_more;
    }
                c->xfer_active = 0;
                c->xrlen = 0;
                c->xfin_recv = 1;
                c->xfin_recv_known = 1;
                c->xslen = 0;
                c->xsnd_nxt = 0;
            } else {
                vlink_conn_close(c, 0x01, "reset");
            }
            return 0;
        }
        case VLINK_FRAME_CONNECTION_CLOSE: {
            uint16_t code = 0;
            uint8_t scope = 0;
            const char *reason = NULL;
            size_t rlen = 0;
            (void)vframe_read_connection_close(payload, plen, &code, &scope, &reason, &rlen);
            (void)code;
            (void)scope;
            {
                char tmp[sizeof c->close_reason];
                size_t n = rlen < sizeof tmp - 1 ? rlen : sizeof tmp - 1;
                if (reason && n > 0) {
                    memcpy(tmp, reason, n);
                    tmp[n] = 0;
                    vlink_conn_close(c, code, tmp);
                } else {
                    vlink_conn_close(c, code, "peer-closed");
                }
            }
            return 0;
        }
        default:
            break;
        }
    }
    if (eliciting) {
        ack_insert(c, p.pn);
        c->ack_pending = 1;
    }
    }
    return 0;
}

/* A fragment may overdraw one quantum. Keep the debt across flushes;
 * a skipped class cannot accumulate unused credit. */
static unsigned send_pick(vlink_conn *c, const uint64_t *ready) {
    for (unsigned i = 0; i < SEND_COUNT; ++i) {
        unsigned k = (c->send_cursor + i) % SEND_COUNT;
        if (!vl_bit_get(ready, k)) {
            if (c->send_credit[k] > 0) c->send_credit[k] = 0;
            continue;
        }
        return k;
    }
    return SEND_COUNT;
}

static void send_charge(vlink_conn *c, unsigned k) {
    int weight = 1;
    if (k == SEND_CTRL) {
        weight = 8; /* Control/signaling always outranks mux data streams */
    } else if (k == SEND_RT) {
        weight = 3;
    } else if (k >= SEND_MUX && k < SEND_COUNT) {
        uint8_t w = c->mux[k - SEND_MUX].weight;
        weight = (w >= 1u && w <= 8u) ? (int)w : 1;
    }
    if (c->send_credit[k] <= 0) c->send_credit[k] += weight * (int64_t)c->mtu;
    c->send_credit[k] -= (int64_t)c->tx.len;
    c->send_cursor = c->send_credit[k] > 0 ? k : (k + 1) % SEND_COUNT;
}

static void remove_tx_dgram(vlink_conn *c, int i) {
    free(c->txd[i].data);
    memmove(c->txd + i, c->txd + i + 1, (size_t)(c->ntxd - i - 1) * sizeof c->txd[0]);
    --c->ntxd;
}

static int flush_slice(vlink_conn *c, uint64_t now, vlink_write_fn write, void *ctx,
                       uint64_t allowance) {
    int guard = 0;
    uint64_t sent_before = c->bytes_sent;

    if (!write) return 0;

    if (c->state == VLINK_CONN_CLOSED) {
        if (c->close_pending) {
            vbuf_reset(&c->fx);
            if (vframe_connection_close(&c->fx, c->close_code, 0, c->close_reason) == 0) {
                if (c->hs_active && !c->hs_done) {
                    vbuf_reset(&c->tx);
                    (void)vpacket_write_initial(&c->tx, c->peer_cid, c->local_cid, 0, c->hs_mode,
                                                c->fx.p, c->fx.len);
                    write(ctx, c->tx.p, c->tx.len);
                } else {
                    (void)emit(c, write, ctx, c->next_pn++);
                }
            }
            c->close_pending = 0;
            wipe_keys(c);
        }
        return 0;
    }

    if (c->hs_active && !c->hs_done) {
        int sent;
        if (!c->hs_started) return 0;
        if (c->hs_deadline == 0) c->hs_deadline = now + 10000;
        if (now >= c->hs_deadline) {
            vlink_conn_close(c, 0x07, "handshake-timeout");
            return 0;
        }
        if (vlink_conn_candidate_key(c)) return 0;
        if (now < c->hs_next_ms) return 0;
        if (c->hs_last && c->hs_last_step >= c->hs.step) {
            /* Our last message is still unacknowledged: resend it verbatim. */
            write(ctx, c->hs_last, c->hs_last_len);
            c->pkts_sent++;
            c->bytes_sent += c->hs_last_len;
            sent = 1;
        } else {
            sent = write_handshake(c, write, ctx, now);
            if (sent < 0) return -1;
        }
        if (sent == 0) {
            /* Nothing to send yet (waiting for the peer): wake later, never
             * spin on a timer that has already expired. */
            c->hs_next_ms = now + 500;
            return 0;
        }
        c->hs_tries++;
        if (c->hs_tries > 10) {
            vlink_conn_close(c, 0x07, "handshake-timeout");
            return 0;
        }
        c->hs_next_ms = now + (500ull << (c->hs_tries > 5 ? 5 : c->hs_tries - 1));
        return 0;
    }

    if (c->connect_pending) {
        /* The first packet is an Initial carrying our source CID. It is
         * retransmitted on PTO until the peer answers; without this a single
         * lost datagram leaves the dialler in CONNECTING forever. */
        if (now >= c->connect_next_ms) {
            if (!c->hello) {
                vbuf_reset(&c->fx);
                if (vframe_ping(&c->fx) != 0) return -1;
                vbuf_reset(&c->tx);
                if (vpacket_write_initial(&c->tx, c->peer_cid, c->local_cid, 0, 0x01, c->fx.p,
                                          c->fx.len) != 0)
                    return -1;
                c->hello = (uint8_t *)malloc(c->tx.len);
                if (!c->hello) return -1;
                memcpy(c->hello, c->tx.p, c->tx.len);
                c->hello_len = c->tx.len;
                c->next_pn = 1;
            }
            write(ctx, c->hello, c->hello_len);
            c->pkts_sent++;
            c->bytes_sent += c->hello_len;
            c->connect_retries++;
            if (c->connect_retries > 6) {
                vlink_conn_close(c, 0x07, k_timeout);
                return 0;
            }
            c->connect_next_ms = now + (500ull << (c->connect_retries - 1));
        }
        return 0; /* no data until the peer has answered */
    }

    /* Drain loss-marked retransmissions ahead of new data. Control segments go
     * immediately (bounded per flush to avoid jitter bursts); bulk
     * retransmissions respect the pacer to prevent bursts. */
    if (c->retx_pending) {
        int rguard = 0;
        int more = 0;
        while (rguard++ < 32 && c->bytes_sent - sent_before < allowance) {
            inflight_ent *best_ctrl = NULL;
            inflight_ent *best_bulk = NULL;
            inflight_ent *e = NULL;
            int i;
            for (i = 0; i < c->ninflight; i++) {
                inflight_ent *it = &c->inflight[i];
                if (it->acked || !it->lost_marked || it->sid >= VL_MUX_FIRST) continue;
                if (c->xfer_fin_done && it->sid == VLINK_XFER_STREAM) {
                    it->lost_marked = 0;
                    continue;
                }
                if (it->sid == VLINK_CONTROL_STREAM) {
                    if (!best_ctrl || it->off < best_ctrl->off) best_ctrl = it;
                } else {
                    if (!best_bulk || it->off < best_bulk->off) best_bulk = it;
                }
            }
            if (best_ctrl) {
                e = best_ctrl;
            } else if (best_bulk) {
                e = best_bulk;
            } else {
                break;
            }
            if (e->sid == VLINK_XFER_STREAM && !vlink_pacer_due(&c->pacer, now)) {
                more = 1;
                break;
            }
            {
                const uint8_t *rdata = retx_data(c, e);
                if (!rdata) {
                    e->acked = 1;
                    e->lost_marked = 0;
                    continue;
                }
                vbuf_reset(&c->fx);
                if (vframe_stream(&c->fx, e->sid, e->off, (uint8_t)(e->fin ? VLINK_STREAM_FIN : 0),
                                  rdata, e->len) != 0)
                    return -1;
                {
                    uint32_t pn;
                    if (c->next_pn == UINT32_MAX) {
                        vlink_conn_close(c, 0x02, "pn-exhausted");
                        return 0;
                    }
                    pn = c->next_pn++;
                    if (emit(c, write, ctx, pn) != 0) return -1;
                    track_retry(c, e, pn, now);
                    c->fast_retx++;
                    cc_on_lost(c);
                    if (e->sid == VLINK_XFER_STREAM) {
                        (void)vlink_pacer_slot(&c->pacer, now, e->len ? e->len : 1, c->srtt,
                                               c->cc.cwnd, vlink_cc_gain_q16(&c->cc));
                    }
                }
            }
        }
        if (!more) {
            int i;
            for (i = 0; i < c->ninflight; i++) {
                if (!c->inflight[i].acked && c->inflight[i].lost_marked) {
                    more = 1;
                    break;
                }
            }
        }
        c->retx_pending = more;
    }

    /* Never duplicate path-specific validation frames on the backup. */
    c->dup_ok = 0;
    if (c->ping_pending) {
        vbuf_reset(&c->fx);
        if (vframe_ping(&c->fx) != 0) return -1;
        if (emit(c, write, ctx, c->next_pn++) != 0) return -1;
        c->ping_pending = 0;
    }

    /* Path advertisements and validation packets go out before data. */
    if (c->path_add_pending) {
        vbuf_reset(&c->fx);
        if (vframe_path_add(&c->fx, c->path_add_id) != 0) return -1;
        if (emit(c, write, ctx, c->next_pn++) != 0) return -1;
        c->path_add_pending = 0;
    }
    for (int pi = 0; c->probe_pending && pi < c->npaths; pi++) {
        if (!(c->probe_pending & (1u << pi))) continue;
        vbuf_reset(&c->fx);
        if (vframe_path_challenge(&c->fx, c->path_challenge[pi]) != 0) return -1;
        if (c->activity) {
            c->measuring |= 1u << pi;
            c->path_probe_at[pi] = now;
            uint64_t budget = 4ull * c->quality[pi].smoothed_ms;
            if (!c->quality[pi].replies || c->missed[pi] >= 2) budget = 1500;
            if (budget < 250) budget = 250;
            if (budget > 1500) budget = 1500;
            /* One quick retry, then allow a slow post-wake radio to answer. */
            c->probe_due[pi] = now + (c->resume_until && !c->missed[pi] ? 250 : budget);
        }
        c->tx_path = pi;
        if (emit(c, write, ctx, c->next_pn++) != 0) return -1;
        c->tx_path = c->active_path;
        c->probe_pending &= ~(1u << pi);
    }
    for (int pi = 0; c->resp_pending && pi < c->npaths; pi++) {
        if (!(c->resp_pending & (1u << pi))) continue;
        vbuf_reset(&c->fx);
        if (vframe_path_response(&c->fx, c->resp_data[pi]) != 0) return -1;
        c->tx_path = pi;
        if (emit(c, write, ctx, c->next_pn++) != 0) return -1;
        c->tx_path = c->active_path;
        c->resp_pending &= ~(1u << pi);
    }

    for (int i = c->ntxd - 1; i >= 0; --i) {
        struct dgram_ent *d = &c->txd[i];
        if (d->ttl && now - d->enq_ms > d->ttl) remove_tx_dgram(c, i);
    }

    while (c->bytes_sent - sent_before < allowance) {
        uint64_t bif = bytes_in_flight(c);
        /* On a reliable carrier the congestion controller must not run at all:
         * it is delay-based, and the TCP pipe's own queueing reads as "our"
         * congestion, which pins cwnd to a few packets (measured: 4544 bytes on
         * a WAN path). The in-flight table and the socket's backpressure bound
         * the rate instead. */
        uint64_t budget = conn_reliable(c) ? (uint64_t)UINT32_MAX
                                           : (c->cc.cwnd > bif ? c->cc.cwnd - bif : 0);
        uint64_t ctrl_avail = queued_end(c) - c->snd_nxt;
        int ctrl_fin = c->fin_queued && !c->fin_sent;
        uint64_t x_want = c->xfer_active ? queued_end_x(c) - c->xsnd_nxt : 0;
        uint64_t x_credit = c->xsnd_max > c->xsnd_nxt ? c->xsnd_max - c->xsnd_nxt : 0;
        uint64_t x_avail = x_want < x_credit ? x_want : x_credit;
        int x_fin = c->xfer_active && c->xfin_queued && !c->xfin_sent;
        int x_fin_only = x_fin && x_want == 0;
        int use_xfer = 0;
        uint64_t avail;
        int fin_pending;
        uint64_t snd_nxt;
        uint32_t chunk;
        int has_data;
        size_t overhead;

        uint64_t ready[VL_BITS_WORDS(SEND_COUNT)] = {0};
        inflight_ent *retry[VL_MUX_SLOTS] = {0};
        int rt = -1, bg = -1;
        int due = vlink_pacer_due(&c->pacer, now);
        c->last_now_ms = now;
        if (c->max_data_retry && now >= c->max_data_retry) {
            c->max_data_value = c->rcv_max;
            c->max_data_pending = 1;
        }
        int maintenance = c->ack_pending || c->max_data_pending || c->max_stream_pending || c->blocked;
        uint64_t credits[VL_BITS_WORDS(VL_MUX_SLOTS)] = {0};
        for (unsigned i = 0; i < VL_MUX_SLOTS; ++i)
            if (mux_credit_due(&c->mux[i]) <= now) vl_bit_set(credits, i);
        if (c->ninflight >= MAX_INFLIGHT - 4) inflight_compact(c);
        /* A retry replaces existing in-flight bytes, so it can run even at
         * full cwnd. It spends the same lane quantum as a new fragment. */
        if (due && c->retx_pending) {
            for (int i = 0; i < c->ninflight; ++i) {
                inflight_ent *e = &c->inflight[i];
                if (e->acked || !e->lost_marked || e->sid < VL_MUX_FIRST) continue;
                int slot = mux_slot(c, e->sid);
                if (slot < 0) continue;
                if (!retry[slot] || e->off < retry[slot]->off) retry[slot] = e;
                vl_bit_set(ready, SEND_MUX + (unsigned)slot);
            }
        }
        if (budget && c->ninflight < MAX_INFLIGHT - 4) {
            int paced = due || conn_reliable(c);
            if (paced) {
                for (unsigned i = 0; i < VL_MUX_SLOTS; ++i)
                    if (mux_ready(&c->mux[i])) vl_bit_set(ready, SEND_MUX + i);
            }
            if (ctrl_avail ? paced : ctrl_fin) vl_bit_set(ready, SEND_CTRL);
            if ((x_avail && paced) || x_fin_only) vl_bit_set(ready, SEND_FILE);
        }
        if (due) {
            for (int i = c->ntxd - 1; i >= 0; --i) {
                if (c->txd[i].lane == VLINK_LANE_REALTIME) rt = i;
                else bg = i;
            }
            if (rt >= 0) vl_bit_set(ready, SEND_RT);
            if (bg >= 0) vl_bit_set(ready, SEND_BG);
        }
        int any_ready = vl_bit_any(ready, VL_BITS_WORDS(SEND_COUNT));
        int any_credits = vl_bit_any(credits, VL_BITS_WORDS(VL_MUX_SLOTS));
        if (!any_ready && !maintenance && !any_credits) {
            if (!due && budget && (ctrl_avail || x_avail)) c->pacer_blocked++;
            break;
        }
        if (guard++ > 256) break;
        unsigned selected = any_ready ? send_pick(c, ready) : SEND_COUNT;
        vl_mux *m = selected >= SEND_MUX && selected < SEND_COUNT ? &c->mux[selected - SEND_MUX] : NULL;
        if (m && retry[selected - SEND_MUX]) {
            inflight_ent *e = retry[selected - SEND_MUX];
            const uint8_t *data = retx_data(c, e);
            if (!data || c->next_pn == UINT32_MAX) return -1;
            vbuf_reset(&c->fx);
            if (vframe_stream(&c->fx, e->sid, e->off, e->fin ? VLINK_STREAM_FIN : 0,
                              data, e->len)) return -1;
            c->dup_ok = 0;
            uint32_t pn = c->next_pn++;
            if (emit(c, write, ctx, pn)) return -1;
            track_retry(c, e, pn, now);
            c->fast_retx++;
            cc_on_lost(c);
            send_charge(c, selected);
            (void)vlink_pacer_slot(&c->pacer, now, e->len ? e->len : 1, c->srtt,
                                   c->cc.cwnd, vlink_cc_gain_q16(&c->cc));
            continue;
        }
        int pick = selected == SEND_RT ? rt : selected == SEND_BG ? bg : -1;
        use_xfer = selected == SEND_FILE;
        avail = use_xfer ? x_avail : selected == SEND_CTRL ? ctrl_avail : 0;
        fin_pending = use_xfer ? x_fin_only : selected == SEND_CTRL && ctrl_fin;
        snd_nxt = use_xfer ? c->xsnd_nxt : c->snd_nxt;
        uint32_t sid = use_xfer ? VLINK_XFER_STREAM : VLINK_CONTROL_STREAM;
        if (m) {
            sid = m->sid;
            snd_nxt = m->sent;
            avail = m->written - m->sent;
            fin_pending = m->finishing && !m->fin_sent;
        }

        overhead = (c->npaths > 1 ? 18 : 14) + 24 + (c->max_data_pending ? 12 : 0) +
                   (c->blocked ? 10 : 0);
        if (c->mtu <= overhead) break;
        chunk = (uint32_t)(avail < (uint64_t)(c->mtu - overhead) ? avail : (c->mtu - overhead));
        /* Never split a retransmission source across the end of its dynamic power-of-2 ring. */
        if (m && m->tx_cap) {
            uint64_t off_in_ring = snd_nxt & (m->tx_cap - 1u);
            if (chunk > m->tx_cap - off_in_ring) chunk = (uint32_t)(m->tx_cap - off_in_ring);
        }
        has_data = chunk > 0;

        for (;;) {
            int rc;
            uint32_t pn;
            int saved_tx = c->tx_path;
            c->dup_ok = !m && !use_xfer && pick < 0;

            /* ACKs follow the path the data arrived on: when that path is the
             * only working one, the reply must not go back the dead way. */
            if (c->ack_pending && !has_data && !m && !use_xfer && pick < 0 && c->last_rx_path >= 0 &&
                c->last_rx_path < c->npaths && c->path_validated[c->last_rx_path])
                c->tx_path = c->last_rx_path;

            vbuf_reset(&c->fx);
            if (c->ack_pending) {
                vlink_ack_range ranges[32];
                size_t count = build_ack_ranges(c, ranges, 32);
                if (vframe_ack(&c->fx, c->largest_pn, 0, ranges, count) != 0) return -1;
            }
            if (c->max_data_pending) {
                if (vframe_max_data(&c->fx, c->max_data_value) != 0) return -1;
            }
            if (c->max_stream_pending) {
                if (vframe_max_stream_data(&c->fx, VLINK_XFER_STREAM, c->max_stream_value) != 0)
                    return -1;
            }
            uint64_t emitted_credits[VL_BITS_WORDS(VL_MUX_SLOTS)] = {0};
            uint64_t emitted_max[VL_MUX_SLOTS];
            size_t whdr = (c->npaths > 1 ? 18u : 14u) + c->tag_len;
            size_t credit_budget = c->mtu > (whdr + 64u) ? (c->mtu - whdr - 48u) : 0;
            for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
                if (!vl_bit_get(credits, i)) continue;
                if (c->fx.len + 18u > credit_budget) break;
                vl_mux *s = &c->mux[i];
                uint64_t new_max = mux_target_max(s);
                if (vframe_max_stream_data(&c->fx, s->sid, new_max)) return -1;
                emitted_max[i] = new_max;
                vl_bit_set(emitted_credits, i);
            }
            if (c->blocked) {
                if (vframe_data_blocked(&c->fx, c->snd_max) != 0) return -1;
            }
            if (pick >= 0) {
                struct dgram_ent *d = &c->txd[pick];
                size_t prefix = c->fx.len;
                if (vframe_datagram(&c->fx, d->lane, d->seq, d->ttl, d->data, d->len) != 0)
                    return -1;
                if ((c->npaths > 1 ? 18u : 14u) + c->fx.len + c->tag_len > c->mtu) {
                    if (!prefix) {
                        remove_tx_dgram(c, pick);
                        break;
                    }
                    /* Send maintenance alone; retry the intact datagram next. */
                    c->fx.len = prefix;
                    pick = -1;
                }
            } else if (has_data || fin_pending) {
                int fin = use_xfer
                              ? (x_fin && c->xsnd_nxt + chunk == queued_end_x(c))
                              : (fin_pending && (avail <= chunk));
                uint8_t fl = (uint8_t)(fin ? VLINK_STREAM_FIN : 0);
                const uint8_t *data = NULL;
                if (has_data) data = m ? (m->tx ? m->tx + (snd_nxt & (m->tx_cap - 1u)) : NULL) :
                                     use_xfer ? sbuf_at_x(c, snd_nxt) : sbuf_at(c, snd_nxt);
                if (has_data && !data) return -1;
                if (vframe_stream(&c->fx, sid, snd_nxt, fl, data, chunk) != 0)
                    return -1;
            }

            {
                size_t wire_hdr = c->npaths > 1 ? 18u : 14u;
                size_t wire_tag = (c->hs_active && c->hs_done) ? 16u : 0u;
                if (wire_hdr + wire_tag + c->fx.len > c->mtu) {
                    size_t excess = wire_hdr + wire_tag + c->fx.len - c->mtu;
                    if ((uint64_t)excess >= chunk) return -1;
                    chunk -= (uint32_t)excess;
                    has_data = chunk > 0;
                    if (!has_data && !c->ack_pending && !c->max_data_pending) break;
                    continue;
                }
            }

            if (c->next_pn == UINT32_MAX) {
                vlink_conn_close(c, 0x02, "pn-exhausted");
                return 0;
            }
            pn = c->next_pn++;
            rc = emit(c, write, ctx, pn);
            if (rc != 0) return -1;

            /* Only the latest cumulative update needs a retry. Do not depend
             * on another read or application traffic to rescue a lost grant. */
            for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
                if (!vl_bit_get(emitted_credits, i)) continue;
                vl_mux *s = &c->mux[i];
                s->credit_pn = pn;
                s->advertised_max = emitted_max[i];
                s->credit_retry = now + (c->rto < 100 ? 100 : c->rto);
            }

            if (pick >= 0) {
                uint32_t bytes = (uint32_t)c->txd[pick].len;
                send_charge(c, selected);
                (void)vlink_pacer_slot(&c->pacer, now, bytes, c->srtt, c->cc.cwnd,
                                       vlink_cc_gain_q16(&c->cc));
                remove_tx_dgram(c, pick);
            } else if (has_data || (fin_pending && chunk == 0)) {
                int fin = use_xfer
                              ? (x_fin && c->xsnd_nxt + chunk == queued_end_x(c))
                              : (fin_pending && (avail <= chunk));
                {
                    int ia = inflight_add(c, pn, sid, snd_nxt, chunk, fin, now);
                    if (ia == -2) break; /* table full: the next tick retries */
                    if (ia != 0) {
                        vlink_conn_close(c, 0x02, k_busy);
                        return -1;
                    }
                }
                c->pn_time[pn & PN_TIME_MASK] = now;
                c->pn_time_ok[pn & PN_TIME_MASK] = 1;
                if (sid == VLINK_CONTROL_STREAM && c->srtt != 0) c->pto_at = now + pto_interval(c);
                vlink_cc_on_sent(&c->cc, 1);
                send_charge(c, selected);
                if (m) {
                    mux_sample(m, now);
                    m->sent += chunk;
                    if (fin) m->fin_sent = 1;
                } else if (use_xfer) {
                    c->xsnd_nxt += chunk;
                    if (fin) c->xfin_sent = 1;
                } else {
                    c->snd_nxt += chunk;
                    if (fin) c->fin_sent = 1;
                }
                (void)vlink_pacer_slot(&c->pacer, now, chunk ? chunk : 1, c->srtt, c->cc.cwnd,
                                       vlink_cc_gain_q16(&c->cc));
            }
            if (c->max_data_pending) {
                c->max_data_pn = pn;
                c->max_data_retry = now + (c->rto < 100 ? 100 : c->rto);
            }
            c->ack_pending = 0;
            c->max_data_pending = 0;
            c->max_stream_pending = 0;
            c->blocked = 0;
            c->tx_path = saved_tx;
            break;
        }
    }
    if (c->bytes_sent != sent_before) c->last_send_ms = now;
    return 0;
}

int vlink_conn_flush(vlink_conn *c, uint64_t now, vlink_write_fn write, void *ctx) {
    return flush_slice(c, now, write, ctx, UINT64_MAX);
}

int vl_egress_flush(const vl_egress_peer *peers, unsigned count, unsigned *cursor,
                    uint64_t now, vlink_write_fn write) {
    if (!count) return 0;
    if (count > 32) return -1;
    if (count == 1) {
        peers[0].conn->egress_debt = 0;
        return vlink_conn_flush(peers[0].conn, now, write, peers[0].ctx);
    }
    /* Bound consecutive application bursts, not the rate. A final packet may
     * overshoot. Path validation/handshake frames keep their own deadlines. */
    const unsigned quantum = 2 * VLINK_MAX_PACKET;
    unsigned start = *cursor % count;
    *cursor = (start + 1) % count;
    int result = 0;
    uint64_t total = 0;
    uint32_t skipped = 0;
    for (unsigned round = 0; round < 128; ++round) {
        unsigned active = 0;
        for (unsigned j = 0; j < count; ++j) {
            if (skipped & (1u << j)) continue;
            const vl_egress_peer *p = &peers[(start + j) % count];
            vlink_conn *c = p->conn;
            uint64_t before = c->bytes_sent;
            unsigned allowance = quantum - c->egress_debt;
            int rc = flush_slice(c, now, write, p->ctx, allowance);
            uint64_t sent = c->bytes_sent - before;
            total += sent;
            if (rc || sent < allowance || c->state != VLINK_CONN_OPEN) {
                if (rc) result = rc;
                c->egress_debt = 0;
                skipped |= 1u << j; /* exhausted, paced or blocked for this poll */
            } else {
                uint64_t excess = sent - allowance;
                c->egress_debt = excess < quantum ? (unsigned)excess : quantum - 1;
                active++;
            }
        }
        if (!active || total >= 256u * VLINK_MAX_PACKET) break;
    }
    return result;
}

/* Retransmission interval. Exponential backoff is capped so that a path that
 * comes back is used again within a second, and an outage is declared by the
 * 45 s dead timer (03 §6.4) rather than by a retry count. */
static uint64_t retx_interval(const vlink_conn *c) {
    uint64_t interval = (uint64_t)c->rto << (c->backoff > 4 ? 4 : c->backoff);
    if (interval > 1000) interval = 1000;
    if (interval < 50) interval = 50;
    return interval;
}

/* PTO interval: one RTT plus a variance allowance, with exponential backoff
 * on repeated firings (docs/03 §6.3). */
static uint64_t pto_interval(const vlink_conn *c) {
    uint64_t pto;
    uint64_t var = (uint64_t)c->rttvar * 4;
    if (var < 10) var = 10;
    pto = (uint64_t)c->srtt + var;
    if (pto < 30) pto = 30;
    if (pto > 250 && c->srtt < 250) pto = 250;
    return pto;
}

static uint64_t oldest_deadline(const vlink_conn *c) {
    const inflight_ent *oldest = NULL;
    for (int i = 0; i < c->ninflight; i++) {
        const inflight_ent *e = &c->inflight[i];
        if (e->acked || e->sid == VLINK_CONTROL_STREAM) continue;
        if (!oldest || e->sent_ms < oldest->sent_ms) oldest = e;
    }
    if (!oldest) return UINT64_MAX;
    uint64_t base = oldest->sent_ms > c->last_ack_ms ? oldest->sent_ms : c->last_ack_ms;
    return base + retx_interval(c);
}

/* Flow-control frames are sent once and cleared. If one is lost while the
 * sender is blocked exactly at that credit, no further data arrives, so the
 * application never reads again and never re-advertises -> deadlock. Refresh
 * a nearly exhausted window periodically until the sender moves. */
static void refresh_credit(vlink_conn *c, uint64_t now) {
    if (c->state != VLINK_CONN_OPEN) return;
    if (c->xfer_active && now - c->credit_at_x >= 100) {
        /* Unconditional re-advertisement: the receiver cannot know whether an
         * earlier MAX_STREAM_DATA made it. Gating on "window almost empty"
         * deadlocked when a large credit frame was lost (sender stuck just
         * below the last delivered value while the receiver saw a wide
         * window). 8-byte frames at 10/s are cheap; STREAM_DATA_BLOCKED can
         * replace this later. */
        uint64_t adv = c->xfer_read + (c->xfer_window ? c->xfer_window : (1u << 20));
        if (adv > c->xrcv_max) c->xrcv_max = adv;
        c->max_stream_value = c->xrcv_max;
        c->max_stream_pending = 1;
        c->credit_at_x = now;
    }
    uint32_t cw = c->conn_win ? c->conn_win : VLINK_INITIAL_MAX_DATA;
    if (c->rcv_max <= c->ctrl_read + (256u << 10) && now - c->credit_at >= 100) {
        c->rcv_max = c->ctrl_read + cw;
        c->max_data_value = c->rcv_max;
        c->max_data_pending = 1;
        c->credit_at = now;
    }
}

static void carrier_backoff(vlink_conn *c, int path, uint64_t now) {
    uint32_t b = c->path_backoff_ms[path] ? c->path_backoff_ms[path] * 2 : 5000;
    if (b > 60000) b = 60000;
    c->path_backoff_ms[path] = b;
    c->path_backoff_until[path] = now + b;
    c->path_last_fail[path] = now;
    c->path_probe_ok_streak[path] = 0;
    c->path_healthy_wins[path] = 0;
}

static void monitor_paths(vlink_conn *c, uint64_t now) {
    for (int i = 0; i < c->npaths; ++i) {
        if (!c->path_validated[i]) continue;
        unsigned bit = 1u << i;
        if (c->probe_due[i] <= now && !(c->probe_pending & bit)) {
            if (c->measuring & bit) {
                c->measuring &= ~bit;
                c->quality[i].misses++;
                c->better[i] = 0;
                if (c->missed[i] < 3) c->missed[i]++;
                if (c->activity == VLINK_ACTIVITY_BACKGROUND || (c->missed[i] >= 2 && !c->resume_until))
                    c->probe_due[i] = now + probe_interval(c);
            }
            if (c->probe_due[i] <= now) (void)vlink_conn_path_probe(c, c->path_ids[i], now);
        }
    }
    if (c->missed[c->active_path] >= 2) {
        int best = best_standby(c, now);
        if (best >= 0) prefer_path(c, best, now, "warm-failover");
    }
}

int vlink_conn_tick(vlink_conn *c, uint64_t now, vlink_write_fn write, void *ctx) {
    int resent = 0;
    int i;

    if (c->state == VLINK_CONN_CLOSED) return 0;
    if (c->hs_active && !c->hs_done) {
        if (c->hs_deadline != 0 && now >= c->hs_deadline)
            vlink_conn_close(c, 0x07, "handshake-timeout");
        return 0;
    }
    if (c->connect_pending) return 0; /* flush() owns the hello timer */

    /* Dead timer: no packet at all for 45 s means the peer is gone. A clock
     * that went backwards (test harness, suspend/resume) is not a timeout. */
    if (c->last_recv_ms != 0 && now < c->last_recv_ms) c->last_recv_ms = now;
    /* Progress on a real stream is stronger evidence than a lost probe. */
    if (c->resume_until && c->last_ack_ms > c->resume_until - 1800)
        c->route_grace = c->resume_until = 0;
    if (c->route_grace && now >= c->route_grace) c->route_grace = 0;
    if (c->resume_until ? now >= c->resume_until :
        (!c->route_grace && c->last_recv_ms != 0 && now - c->last_recv_ms > 45000)) {
        vlink_conn_close(c, 0x07, k_timeout);
        return 0;
    }
    refresh_credit(c, now);

    if (c->activity && !(c->network & VLINK_NET_UNAVAILABLE) && c->state == VLINK_CONN_OPEN)
        monitor_paths(c, now);

    /* Keepalive: an idle session must not look dead to the peer (03 §6.4). */
    if (c->state == VLINK_CONN_OPEN && c->last_send_ms != 0 &&
        now - c->last_send_ms > 15000)
        c->ping_pending = 1;

    /* Path probes that got no response are retried on a fixed budget. */
    {
        int k;
        for (k = 0; k < c->npaths; k++) {
            if (c->path_validated[k] || c->path_probe_at[k] == 0) continue;
            if (now - c->path_probe_at[k] > 1000) {
                if (c->path_probe_tries[k] >= 3) {
                    c->path_probe_at[k] = 0; /* give up */
                    continue;
                }
                c->path_probe_tries[k]++;
                c->probe_pending |= 1u << k;
                c->path_challenge[k] = now + (uint64_t)k;
                c->path_probe_at[k] = now;
            }
        }
    }
    /* Carrier policy: a path that keeps dropping packets is not worth staying
     * on while a reliable carrier is available; and once the reliable carrier
     * is in use, the other paths are probed so the session can go back when
     * they are healthy again. A path that just failed is not retried until its
     * backoff expires, and the backoff doubles on every repeat failure. */
    if (c->state == VLINK_CONN_OPEN && c->reliable && c->reliable_path >= 0 && c->npaths > 1) {
        if (c->win_at == 0) c->win_at = now;
        if (now - c->win_at >= 1000) {
            static int dbg_tcp = -1;
            int rel = c->reliable_path;
            int cur = c->active_path;
            /* ACK and loss can arrive a window later than send. Compare only
             * resolved attempts, not outcomes against unrelated new traffic. */
            uint64_t samples = (uint64_t)c->win_acked[cur] + c->win_lost[cur];
            if (dbg_tcp < 0) dbg_tcp = getenv("VLINK_DEBUG_TCP") != NULL;
            if (dbg_tcp)
                fprintf(stderr,
                        "vlink: policy now=%llu win_at=%llu cur=%d rel=%d npaths=%d sent=%u "
                        "acked=%u lost=%u marked=%llu ok0=%llu probe0=%llu backoff0=%llu val0=%d\n",
                        (unsigned long long)now, (unsigned long long)c->win_at, cur, rel, c->npaths,
                        (unsigned)c->win_sent[cur], (unsigned)c->win_acked[cur], (unsigned)c->win_lost[cur],
                        (unsigned long long)c->dbg_marked,
                        (unsigned long long)c->path_ok_at[0],
                        (unsigned long long)c->path_probe_at[0],
                        (unsigned long long)c->path_backoff_until[0], c->path_validated[0]);
            if (cur != rel) {
                /* Keep a bound standby alive across the node's 30 s sweep. */
                if (!c->activity && !c->probe_pending && now - c->path_probe_at[rel] >= 10000)
                    (void)vlink_conn_path_probe(c, c->path_ids[rel], now);
                /* 30%: a path that drops a third of the window is already far
                 * slower than a reliable carrier (measured: UDP at 83% loss ran
                 * at 0.10 MiB/s against 2.4-3.7 MiB/s on the TCP carrier), and
                 * a flapping path dilutes the per-window average. */
                if (samples >= 4 && (uint64_t)c->win_lost[cur] * 10u > samples * 3u &&
                    c->path_validated[rel] && (!c->activity || warm_path(c, rel, now))) {
                    carrier_backoff(c, cur, now);
                    c->active_path = rel;
                    c->tx_path = rel;
                    snprintf(c->policy_reason, sizeof c->policy_reason, "loss->reliable");
                } else if (samples >= 4 && (uint64_t)c->win_lost[cur] * 20u <= samples) {
                    /* Sustained healthy windows decay previous backoff so a
                     * long-lived session is not stuck at 60 s forever. */
                    if (c->path_healthy_wins[cur] < 255u) c->path_healthy_wins[cur]++;
                    if (c->path_healthy_wins[cur] >= 30u) {
                        c->path_backoff_ms[cur] = 0;
                        c->path_healthy_wins[cur] = 0;
                    }
                } else if (samples >= 4) {
                    c->path_healthy_wins[cur] = 0;
                }
            } else if (!c->activity) {
                int k;
                for (k = 0; k < c->npaths; k++) {
                    if (k == rel || !c->path_validated[k] || c->path_ids[k] == VLINK_PATH_RELAY_ID) continue;
                    if (now < c->path_backoff_until[k]) continue;
                    if (c->path_probe_at[k] == 0 || now - c->path_probe_at[k] >= 1000) {
                        /* Previous probe went unanswered: reset streak. */
                        if (c->path_probe_at[k] != 0 && c->path_ok_at[k] < c->path_probe_at[k])
                            c->path_probe_ok_streak[k] = 0;
                        c->probe_pending |= 1u << k;
                        c->path_challenge[k] = now + (uint64_t)k;
                        c->path_probe_at[k] = now;
                    }
                    /* Require 2 consecutive probe replies before switching back
                     * so a single lucky probe on a lossy path cannot ping-pong. */
                    if (c->path_probe_ok_streak[k] >= 2u && c->path_ok_at[k] != 0 &&
                        now - c->path_ok_at[k] < 1500 && c->win_lost[k] == 0) {
                        c->path_probe_ok_streak[k] = 0;
                        c->active_path = k;
                        c->tx_path = k;
                        snprintf(c->policy_reason, sizeof c->policy_reason, "reliable->healthy");
                        break;
                    }
                }
            }
            memset(c->win_sent, 0, sizeof c->win_sent);
            memset(c->win_acked, 0, sizeof c->win_acked);
            memset(c->win_lost, 0, sizeof c->win_lost);
            c->win_at = now;
        }
    }

    if (c->ninflight == 0) return 0;

    /* Failover: no ACK progress for a few hundred ms means the active path is
     * gone; move to a validated standby and retransmit immediately so the
     * control lane's gap stays inside the T4-1 budget (300 ms). */
    if (c->state == VLINK_CONN_OPEN && c->npaths > 1 && !c->resume_until) {
        int k;
        int alt = -1;
        if (now > c->last_ack_ms && now - c->last_ack_ms >= stall_budget(c) && now >= stalled_at(c)) {
            if (c->activity) {
                alt = best_standby(c, now);
                if (alt >= 0) snprintf(c->policy_reason, sizeof c->policy_reason, "ack-stall");
            } else {
                vlink_policy_input pin;
                vlink_plan plan;
                memset(&pin, 0, sizeof pin);
                pin.npaths = c->npaths;
                pin.pin = -1;
                pin.prefer[0] = -1;
                pin.now_ms = now;
                pin.low_latency = 1;
                for (k = 0; k < c->npaths; k++) {
                    vlink_path *pp = &pin.paths[k];
                    pp->used = 1;
                    pp->kind = k == 0 ? VLINK_PATH_LAN : VLINK_PATH_PUNCH;
                    pp->state = c->path_validated[k] ? VLINK_PATH_VALIDATED : VLINK_PATH_NEW;
                    pp->srtt_ms = c->path_srtt[k];
                    pp->last_success_ms = 1; /* sticky handled separately */
                    pp->backoff_until_ms = c->path_backoff_until[k];
                }
                /* The path that just went silent is out of the running. */
                if (c->active_path < pin.npaths)
                    pin.paths[c->active_path].state = VLINK_PATH_DEGRADED;
                if (vlink_policy_plan(&pin, &plan) == 0 && plan.lane_path[0] >= 0 &&
                    plan.lane_path[0] != c->active_path && plan.lane_path[0] < c->npaths &&
                    c->path_validated[plan.lane_path[0]] &&
                    (c->path_last_fail[plan.lane_path[0]] == 0 ||
                     now - c->path_last_fail[plan.lane_path[0]] >= 3000)) {
                    alt = plan.lane_path[0];
                    snprintf(c->policy_reason, sizeof c->policy_reason, "%s", plan.reason);
                }
            }
            if (alt >= 0) {
                inflight_ent *oldest = NULL;
                uint32_t pn;
                for (i = 0; i < c->ninflight; i++) {
                    if (c->inflight[i].acked) continue;
                    if (!oldest || c->inflight[i].sent_ms < oldest->sent_ms)
                        oldest = &c->inflight[i];
                }
                if (c->reliable && alt == c->reliable_path)
                    carrier_backoff(c, c->active_path, now);
                else c->path_last_fail[c->active_path] = now;
                c->active_path = alt;
                c->tx_path = alt;
                if (c->activity) c->switch_after = now + 5000;
                c->last_ack_ms = now;
                c->pto_at = 0;
                c->pto_count = 0;
                if (oldest) {
                    const uint8_t *rdata = retx_data(c, oldest);
                    if (rdata) {
                        vbuf_reset(&c->fx);
                        if (vframe_stream(&c->fx, oldest->sid, oldest->off,
                                          (uint8_t)(oldest->fin ? VLINK_STREAM_FIN : 0), rdata,
                                          oldest->len) != 0)
                            return -1;
                        pn = c->next_pn++;
                        if (emit(c, write, ctx, pn) != 0) return -1;
                        track_retry(c, oldest, pn, now);
                        return 1;
                    }
                }
            }
        }
    }

    /* PTO for the control lane only: a lost tail packet there has no later
     * packet to trigger SACK-based fast retransmit, and a 500 ms RTO blows
     * the Lane C latency budget. Bulk keeps the RTO path so long transfers
     * are unaffected. */
    if (c->last_ack_ms != 0 && c->srtt != 0) {
        uint64_t pto = pto_interval(c) << (c->pto_count > 3 ? 3 : c->pto_count);
        if (c->pto_at == 0) c->pto_at = c->last_ack_ms + pto;
        if (now >= c->pto_at && c->pto_count < 6) {
            inflight_ent *oldest = NULL;
            uint32_t pn;
            for (i = 0; i < c->ninflight; i++) {
                if (c->inflight[i].acked) continue;
                if (c->inflight[i].sid != VLINK_CONTROL_STREAM) continue;
                if (!oldest || c->inflight[i].sent_ms < oldest->sent_ms)
                    oldest = &c->inflight[i];
            }
            if (oldest) {
                const uint8_t *rdata = retx_data(c, oldest);
                if (!rdata) {
                    /* The buffer moved on: the segment was already delivered. */
                    c->pto_at = now + pto;
                } else {
                    vbuf_reset(&c->fx);
                    if (vframe_stream(&c->fx, oldest->sid, oldest->off,
                                      (uint8_t)(oldest->fin ? VLINK_STREAM_FIN : 0), rdata,
                                      oldest->len) != 0)
                        return -1;
                    pn = c->next_pn++;
                    if (emit(c, write, ctx, pn) != 0) return -1;
                    track_retry(c, oldest, pn, now);
                    c->pto_count++;
                    c->pto_at = now + pto;
                    /* PTO is a probe, not a congestion signal. */
                    return 1;
                }
            }
        }
    }

    /* RTO / tail-loss fallback: fire only after a whole RTO with no ACK
     * progress. Per-packet deadlines stormed whenever the congestion window
     * took longer to drain than the RTO (e.g. a 1 MiB window on a 4.5 MB/s
     * path needs ~220 ms while the RTO is ~200 ms), turning every in-flight
     * packet into a "lost" one. Two probes per RTO, then exponential backoff,
     * which is RFC 9002 PTO semantics for the bulk lane. */
    if (now >= c->last_ack_ms && now - c->last_ack_ms >= retx_interval(c)) {
        int probes = 0;
        while (probes < 2) {
            inflight_ent *oldest = NULL;
            uint32_t pn;
            for (i = 0; i < c->ninflight; i++) {
                inflight_ent *e = &c->inflight[i];
                if (e->acked || e->sid == VLINK_CONTROL_STREAM) continue;
                if (!oldest || e->sent_ms < oldest->sent_ms) oldest = e;
            }
            if (!oldest || now < oldest->sent_ms || now - oldest->sent_ms < retx_interval(c)) break;
            {
                const uint8_t *rdata = retx_data(c, oldest);
                if (!rdata) {
                    /* The buffer moved past this segment; retransmitting it
                     * would read unrelated bytes. Treat it as delivered. */
                    oldest->acked = 1;
                    oldest->lost_marked = 0;
                    break;
                }
                vbuf_reset(&c->fx);
                if (vframe_stream(&c->fx, oldest->sid, oldest->off,
                                  (uint8_t)(oldest->fin ? VLINK_STREAM_FIN : 0), rdata,
                                  oldest->len) != 0)
                    return -1;
            }
            pn = c->next_pn++;
            if (emit(c, write, ctx, pn) != 0) return -1;
            if (!oldest->lost_marked) c->win_lost[oldest->path]++;
            track_retry(c, oldest, pn, now);
            c->rto_retx++;
            (void)vlink_pacer_slot(&c->pacer, now, oldest->len ? oldest->len : 1, c->srtt,
                                   c->cc.cwnd, vlink_cc_gain_q16(&c->cc));
            probes++;
            resent++;
            break; /* one probe per tick; the next tick may send the second */
        }
        if (probes > 0) {
            if (c->backoff < 4) c->backoff++;
            return 1;
        }
    }

    if (resent > 0 && c->backoff < 4) c->backoff++;
    return 0;
}

int vlink_conn_timeout_ms(const vlink_conn *c, uint64_t now) {
    uint64_t best = UINT64_MAX;

    if (c->state == VLINK_CONN_CLOSED) return c->close_pending ? 0 : -1;
    if (c->hs_active && !c->hs_done) {
        uint64_t when;
        if (!c->hs_started) return 0;
        when = vlink_conn_candidate_key(c) ? c->hs_deadline : c->hs_next_ms;
        if (c->hs_deadline != 0 && c->hs_deadline < when) when = c->hs_deadline;
        if (when <= now) return 0;
        if (when - now > (uint64_t)INT32_MAX) return INT32_MAX;
        return (int)(when - now);
    }
    for (unsigned i = 0; i < VL_MUX_SLOTS; ++i) {
        uint64_t due = mux_credit_due(&c->mux[i]);
        if (due < best) best = due;
    }
    if (c->ack_pending || c->max_data_pending || c->max_stream_pending || c->retx_pending ||
        c->blocked || c->ping_pending || c->probe_pending || c->resp_pending || c->path_add_pending) return 0;
    if (c->ninflight > 0 && c->last_ack_ms != 0 && c->srtt != 0 && c->pto_count < 6) {
        uint64_t pto = pto_interval(c) << (c->pto_count > 3 ? 3 : c->pto_count);
        uint64_t when = c->pto_at ? c->pto_at : c->last_ack_ms + pto;
        /* Match tick's control-only PTO. ACKed slots may remain allocated
         * indefinitely; a timer with no eligible packet would spin poll(0). */
        for (int i = 0; when < best && i < c->ninflight; ++i) {
            const inflight_ent *e = &c->inflight[i];
            if (!e->acked && e->sid == VLINK_CONTROL_STREAM) {
                best = when;
                break;
            }
        }
    }

    /* A nearly exhausted window may need the periodic re-advertisement from
     * tick(); without this wakeup an app that sleeps on next_timeout_ms never
     * runs tick and a lost credit frame still deadlocks the transfer. */
    if (c->state == VLINK_CONN_OPEN) {
        uint64_t d;
        if (c->xfer_active && c->xrcv_max <= c->xfer_read + (256u << 10)) {
            d = c->credit_at_x + 100;
            if (d < best) best = d;
        }
        if (c->max_data_retry && c->max_data_retry < best) best = c->max_data_retry;
        if (c->rcv_max <= c->ctrl_read + (256u << 10)) {
            d = c->credit_at + 100;
            if (d < best) best = d;
        }
    }

    if (c->connect_pending) {
        best = c->connect_next_ms;
    } else {
        if (c->ninflight > 0) {
            uint64_t d = oldest_deadline(c);
            if (d < best) best = d;
        }
        /* Pending output that the pacer has not released yet. */
        int bulk_ready = c->xfer_active &&
            ((queued_end_x(c) > c->xsnd_nxt && c->xsnd_max > c->xsnd_nxt) ||
             (queued_end_x(c) == c->xsnd_nxt && c->xfin_queued && !c->xfin_sent));
        int stream_ready = queued_end(c) > c->snd_nxt || (c->fin_queued && !c->fin_sent) || bulk_ready;
        for (unsigned slot = 0; slot < VL_MUX_SLOTS && !stream_ready; ++slot)
            stream_ready = mux_ready(&c->mux[slot]);
        if (stream_ready && !conn_reliable(c) && bytes_in_flight(c) >= c->cc.cwnd)
            stream_ready = 0; /* wait for ACK or loss detection, not a busy spin */
        if (stream_ready || c->ntxd) {
            if ((stream_ready && conn_reliable(c)) || vlink_pacer_due(&c->pacer, now)) return 0;
            uint64_t slot = now + ((c->pacer.next_q32 >> 32) - (uint32_t)now);
            if (slot < best) best = slot;
        }
    }

    if (c->activity && c->state == VLINK_CONN_OPEN && !c->connect_pending) {
        if (c->resume_until && c->resume_until < best) best = c->resume_until;
        if (c->route_grace && c->route_grace < best) best = c->route_grace;
        if (!c->resume_until && c->ninflight && best_standby(c, now) >= 0) {
            uint64_t due = stalled_at(c);
            if (due < best) best = due;
        }
        if (!(c->network & VLINK_NET_UNAVAILABLE)) {
            for (int i = 0; i < c->npaths; ++i)
                if (c->path_validated[i] && c->probe_due[i] < best) best = c->probe_due[i];
        }
    }
    if (best == UINT64_MAX) return -1;
    if (best <= now) return 0;
    if (best - now > (uint64_t)INT32_MAX) return INT32_MAX;
    return (int)(best - now);
}

const char *vlink_conn_close_reason(const vlink_conn *c) { return c->close_reason; }

void vlink_conn_debug(const vlink_conn *c, uint64_t now_ms, vlink_conn_dbg *out) {
    out->sbase = c->sbase;
    out->slen = c->slen;
    out->snd_nxt = c->snd_nxt;
    out->snd_max = c->snd_max;
    out->next_q32 = c->pacer.next_q32;
    out->cwnd = c->cc.cwnd;
    out->pacer_ready = vlink_pacer_ready(&c->pacer, now_ms);
    out->ninflight = c->ninflight;
    out->xsnd_max = c->xsnd_max;
    out->xsnd_nxt = c->xsnd_nxt;
    out->xsbase = c->xsbase;
    out->xrcv_max = c->xrcv_max;
    out->xrcv_next = c->xrcv_next;
    out->xfer_read = c->xfer_read;
    out->ctrl_read = c->ctrl_read;
    out->xrlen = c->xrlen;
    out->xslen = c->xslen;
    out->xfer_active = c->xfer_active;
    out->pacer_blocked = c->pacer_blocked;
    out->unacked_xfer = 0;
    out->first_unacked_off = UINT64_MAX;
    out->first_unacked_pn = 0;
    out->first_unacked_retx = 0;
    out->first_unacked_lost = 0;
    {
        int i;
        for (i = 0; i < c->ninflight; i++) {
            const inflight_ent *e = &c->inflight[i];
            if (e->acked || e->sid != VLINK_XFER_STREAM) continue;
            out->unacked_xfer++;
            if (e->off < out->first_unacked_off) {
                out->first_unacked_off = e->off;
                out->first_unacked_pn = e->pn;
                out->first_unacked_retx = e->retx_cnt;
                out->first_unacked_lost = e->lost_marked;
            }
        }
    }
    out->srtt = c->srtt;
    out->latest_rtt = c->latest_rtt;
    out->rttvar = c->rttvar;
    out->rto = c->rto;
    out->fast_retx = c->fast_retx;
    out->rto_retx = c->rto_retx;
    out->spurious_retx = c->spurious_retx;
}

void vlink_conn_get_stats(const vlink_conn *c, vlink_stats *out) {
    memset(out, 0, sizeof *out);
    out->bytes_sent = c->bytes_sent;
    out->bytes_received = c->bytes_received;
    out->packets_sent = c->pkts_sent;
    out->packets_received = c->pkts_recv;
    out->retransmits = c->retransmits;
    out->cwnd = c->cc.cwnd;
    out->srtt_ms = c->srtt;
    out->rto_ms = c->rto;
    out->lost_packets = c->lost;
}
