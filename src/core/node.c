#define VLINK_OS_SOCKET_MACROS
#include "platform/vlink_os.h"
#include "vlink/vlink.h"
#include "vlink/carrier.h"
#include "vlink/race.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "core/conn.h"
#include "core/frame_reader.h"
#include "core/link.h"
#include "core/session_owner.h"
#include "util/varint.h"
#ifndef VLINK_OMIT_PUNCH
#include "monocypher.h"
#endif
#include "core/endpoint.h"
#include "core/transfer.h"
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
#include "path/rv_wire.h"
#endif
#ifndef VLINK_OMIT_STUN
#include "path/stun.h"
#endif
#include "identity/base32.h"
#include "identity/identity.h"
#include "identity/pairing.h"
#include "identity/sas.h"
#include "wire/packet.h"

#define MAX_SESSIONS 64
#define VLINK_PROTO_VER 2u
#define VLINK_LOCAL_CAPS (VLINK_CAP_ABS_FLOW | VLINK_CAP_CHAN_PRIO | VLINK_CAP_CHAN_ABORT | \
                          VLINK_CAP_VARINT_CH | VLINK_CAP_MULTI_BRIDGE | VLINK_CAP_TIERED_AUTH)
#define PROBE_LEN 20
#define CHAN_WINDOW VL_MUX_WINDOW
#define CHAN_CREDIT 0x54u
#define CHAN_PRIO   0x55u
#define CHAN_ABORT  0x56u
#define CHAN_WINDOW_FLAG 0x80u
#define CHAN_MUX_FLAG 0x40u

/* Channel ID wire codec: 1..255 uses 1 legacy byte; >=256 uses 0x00 escape + QUIC varint. */
static size_t chan_encode_id(uint8_t *buf, size_t cap, uint32_t ch) {
    if (!ch || cap < 1) return 0;
    if (ch <= 255u) {
        buf[0] = (uint8_t)ch;
        return 1;
    }
    if (cap < 2) return 0;
    buf[0] = 0;
    size_t vlen = 0;
    if (vlink_varint_write(buf + 1, cap - 1, (uint64_t)ch, &vlen) != 0) return 0;
    return 1 + vlen;
}

static int chan_decode_id(const uint8_t *payload, size_t plen, uint32_t *out_ch, size_t *out_hdr) {
    if (!payload || plen < 1) return -1;
    if (payload[0] != 0) {
        *out_ch = payload[0];
        *out_hdr = 1;
        return 0;
    }
    uint64_t v = 0;
    size_t vlen = 0;
    if (plen < 2 || vlink_varint_read(payload + 1, plen - 1, &v, &vlen) != 0 ||
        v < 256u || v > UINT32_MAX) {
        return -1;
    }
    *out_ch = (uint32_t)v;
    *out_hdr = 1 + vlen;
    return 0;
}

struct vlink_stream {
    vlink_session *session;
    uint32_t channel;
    int used;
    int open;
    int eof;      /* peer sent FIN */
    int sent_fin; /* we sent FIN: half-closed send direction */
    int rejected;
    int windowed, fin_pending, abort_pending;
    vl_mux *mux;
    int initiated, discard;
    uint64_t written, peer_read, consumed, reported;
    uint8_t *rx;
    size_t rx_len;
    size_t rx_cap;
};

struct app_msg {
    uint8_t type;
    uint8_t *data;
    size_t len;
};

struct vlink_channel {
    vlink_session *session;
    vlink_channel_kind kind;
    int writing;
};

struct vlink_session {
    vlink_node *node;
    vlink_conn *conn;
    vl_endpoint peer;
    vlink_state_fn callback;
    void *ctx;
    int last_state;
    int notified_closed;
    int private_attempt;
    int dead;
    uint32_t pins;
    vl_session_owner *owner;
    uint64_t created_seq;
    int event_open, event_paired, event_readable;
    uint32_t event_path;
    int role;
    int probe_pending;
    uint64_t probe_at;
    int probe_tries;
    uint8_t psk[32];
    uint8_t expect_pub[32];
    int have_expect;
    int pairing;
    int opened;
    int paired_done;
    /* TCP carrier (docs/08): -1 means the session uses the UDP socket. */
    struct tcp_conn *carrier;
    int tcp_path_idx; /* conn path index of the TCP carrier, -1 when none */
    int maintain_tcp;
    int automatic_tcp;
    uint64_t tcp_verify_until;
    uint64_t sent_packets[4], received_packets[4];
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    uint64_t observed_udp_ms;
    int observed_udp;
    vlink_session *relay_other;
    enum { RELAY_NONE, RELAY_INNER, RELAY_LEG, RELAY_BRIDGE, RELAY_WAIT } relay_role;
    uint8_t relay_expected[32];
    int relay_only, relay_confirmed;
    uint8_t relay_route[12];
    uint64_t relay_probe, relay_until;
    uint64_t direct_probe, direct_until;
#endif
    /* Only the endpoint that requested a standby may restore it. */
    char retry_host[VL_HOST_CAP];
    uint16_t retry_port;
    int retry_fd;
    uint32_t retry_delay;
    uint64_t retry_at, attached_at;
    uint64_t dial_deadline, fallback_at;
    uint16_t dial_tcp_port;
    int dial_connecting, tcp_only;
    uint8_t *tcp_out;
    size_t tcp_outcap;
    size_t tcp_outlen;
    size_t tcp_out_start;
    int tcp_paused; /* backpressure: conn must not produce until TCP drains */
    uint64_t tcp_pause_count, tcp_resume_count;
    char peer_name[64];

    /* compare-code pairing */
    int sas_active;
    int sas_role;
    uint8_t sas_h[64];
    uint8_t sas_ni[32];
    uint8_t sas_nr[32];
    uint8_t sas_commit[64];
    int sas_sent_confirm;
    int sas_got_confirm;
    int sas_user_confirm;
    int sas_code_shown;
    char sas_code[7];
    uint8_t sas_rx[512];
    size_t sas_rx_len;
    vlink_sas_fn sas_cb;
    void *sas_ctx;

    struct {
        uint32_t id;
        vl_endpoint addr;
    } paths[4];
    int npaths;

    vl_frame_reader frames;

#define MAX_CHANS ((int)VL_MUX_SLOTS)
    struct vlink_stream chans[VL_MUX_SLOTS];
    uint32_t next_mux;
    vlink_channel channels[VLINK_CHANNEL_BACKGROUND + 1];
#ifndef VLINK_OMIT_TASKS
    transfer_queue transfers;
#endif
    int framed; /* use the message layer: poll drains and dispatches */
    int dedicated; /* stays set after close: no legacy reads of residual bytes */
    struct app_msg appq[16];
    int drain_pending;
    int appq_head;
    int appq_len;
    int caps_sent;
    int caps_received;
    int peer_draining;
    uint32_t drain_generation;
    uint16_t peer_drain_grace_s;
    uint16_t peer_proto_ver;
    uint32_t peer_caps;
    uint32_t negotiated_caps;
};

#define MAX_FWD_SERVICES 64
#define MAX_FWD_LISTENS 8
#define MAX_FWD_CONNS 64
#define MAX_TCP_CONNS 64
/* Public TCP DoS guard: cap unauthenticated/half-open TCP carriers to 1/4 of slots
 * and close idle unbound carriers after 3s so authenticated family peers never starve. */
#define MAX_TCP_UNAUTH (MAX_TCP_CONNS / 4)
/* Per-connection send backlog for the TCP carrier. The queue must hold what
 * the conn produces while TCP drains: the high-water mark stops production
 * between polls, but one flush can still add a full in-flight table (~1.2 MiB),
 * so the capacity needs headroom above the mark. On a reliable carrier the
 * conn has no congestion window, so it can outrun a slow pipe by a lot. */
#define TCP_OUT_CAP (8u << 20)
#define TCP_OUT_CAP_LOWMEM (256u << 10)
#define TCP_OUT_HIGHWATER (3u << 20)
static inline size_t session_tcp_highwater(const vlink_session *s) {
    return (s && s->tcp_outcap > 0) ? (s->tcp_outcap * 3u / 8u) : TCP_OUT_HIGHWATER;
}
/* Bulk frames are batched into large writes: one 1150-byte write per frame
 * costs far more than the same bytes in one 32 KiB write, and that showed up
 * as a 17-35% gap to raw TCP on a WAN path. Small (control-ish) packets still
 * go out immediately so their latency is unaffected. */
#define TCP_OUT_BATCH (32u << 10)
/* A carrier that delivered nothing for this long (or whose session died) is
 * closed: otherwise half-open connections hold slots forever and the fifth
 * connection is rejected. */
#define VLINK_TCP_IDLE_MS 30000
/* A carrier that never delivered a frame is not a session: do not let it hold
 * a slot for long. */
#define VLINK_TCP_IDLE_UNBOUND_MS 3000
#define FWD_BUF 16384
#define CHAN_CHUNK 1000u

struct fwd_service {
    int used;
    char name[32];
    vl_endpoint target;
    uint8_t allow_pub[32];
    int has_allow; /* a peer key was granted */
    int allow_any; /* explicit "any paired peer" grant */
};

struct fwd_listen {
    int used;
    int fd;
    char service[32];
    vlink_session *session;
    vlink_link *link; /* exclusive with session; never cache a generation */
};

struct fwd_conn {
    int used;
    int fd;
    int connected;
    uint64_t connect_until;
    vlink_stream *stream;
    struct fwd_service *service; /* NULL for a local listener's outbound stream */
    vlink_link *link;
    uint8_t out[FWD_BUF];
    size_t out_len;
    size_t out_off;
    uint8_t in[FWD_BUF];
    size_t in_len;
    int eof_in;  /* TCP read side closed */
    int eof_out; /* stream read side closed */
};

/* A reliable framed carrier owns either one socket or one callback table. */
struct tcp_conn {
    int fd;
    vlink_carrier_io io;
    unsigned writes_left; /* limit callback work per poll */
    uint8_t rbuf[4 + 2048];
    size_t rlen;
    vlink_session *bound;
    uint64_t last_ms;
    uint64_t created_ms; /* Hard handshake deadline anchor (immune to 1-byte Slowloris refresh) */ /* last frame read or written on this carrier */
};

struct probe_record {
    vl_endpoint addr;
    uint64_t at;
    int used;
};

struct vlink_dial_race {
    vlink_node *node;
    vlink_dial_race *next;
    vlink_path_race *scheduler;
    uint8_t expected[32];
    vlink_endpoint endpoints[VLINK_MAX_PATHS];
    unsigned tcp_mask;
    unsigned standby_mask;
    vlink_session *attempts[VLINK_MAX_PATHS];
    uint64_t wake, end;
    int winner;
    vlink_result status;
};

static void race_drive(vlink_dial_race *r, uint64_t now);
static int race_unicast(const vl_endpoint *addr);

#if !defined(VLINK_OMIT_STUN) || !defined(VLINK_OMIT_RENDEZVOUS_CLIENT) || !defined(VLINK_OMIT_PUNCH)
struct udp_query {
    vl_endpoint server;
    vlink_endpoint mapped;
    uint8_t request[64];
    size_t len;
    uint64_t deadline, wake;
    unsigned sends;
    vlink_result status;
};
#endif

struct vlink_node {
    vlink_activity activity;
    unsigned network;
    vlink_link *links;
    vlink_dial_race *races;
    vlink_config cfg;
    struct probe_record recent_probes[8];
    int fd;
    int family, dual;
    int tcp_fd; /* listener, -1 when the TCP carrier is disabled */
    int draining; /* 1 after vlink_node_stop_accepting: ignore new UDP handshakes too */
    int reuse_port;
    int low_memory; /* 1 = <2 MB RSS profile (iOS Keyboard Extension / embedded) */
    struct tcp_conn tcp[MAX_TCP_CONNS];
    uint16_t port;
    vlink_accept_fn accept;
    void *accept_ctx;
    vlink_event_fn handler;
    void *handler_ctx;
    int polling;
    vlink_session *sessions[MAX_SESSIONS];
    int nsessions;
    uint64_t next_session_seq;
    unsigned udp_cursor;
    vlink_identity *identity;
    int secure;
    uint8_t psk[32];
    char pub_hex[65];
    uint8_t pending_secret[32];
    uint64_t pending_expires;
    int pending_valid;
    vlink_sas_fn sas_cb;
    void *sas_ctx;
#ifndef VLINK_OMIT_PUNCH
    struct {
        struct udp_query q;
        uint8_t peer[32], secret[32];
        unsigned replies;
        int confirmed;
    } punch;
#endif
#ifndef VLINK_OMIT_STUN
    struct udp_query stun;
#endif
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    struct udp_query rv;
#endif
    vlink_service_fn service_cb;
    void *service_ctx;
#ifndef VLINK_OMIT_FORWARD
    struct fwd_service services[MAX_FWD_SERVICES];
    struct fwd_listen listens[MAX_FWD_LISTENS];
    struct fwd_conn conns[MAX_FWD_CONNS];
#endif
};

static void session_release(vlink_node *n, vlink_session *s);
#ifndef VLINK_OMIT_FORWARD
static void fwd_conn_close(struct fwd_conn *fc);
#endif
static void tcp_flush_session(vlink_session *s);
static void tcp_drop(vlink_session *s, const char *why);
static int tcp_queue_frame(vlink_session *s, const uint8_t *pkt, size_t len);
static void tcp_conn_close(vlink_node *node, struct tcp_conn *tc);
static void tcp_note(const char *what, const char *why, int fd, int err);

/* A session needs the message layer if the app uses it, or if this node
 * hosts service forwards (CHAN_OPEN arrives for them). */
static int session_is_framed(vlink_node *n, vlink_session *s) {
    if (s->dedicated) return s->owner != NULL;
    if (s->framed || n->service_cb) return 1;
#ifndef VLINK_OMIT_FORWARD
    for (int k = 0; k < MAX_FWD_SERVICES; k++) {
        if (n->services[k].used) return 1;
    }
#endif
    return 0;
}
static int session_has_room(const vlink_session *s) {
    return s->owner ? s->owner->rx.state == VL_SLOT_EMPTY : s->appq_len < 16;
}
static void session_dispatch_frames(vlink_session *s);
static int task_owns_bulk(const vlink_session *s);
static void chan_handle(vlink_session *s, uint8_t type, const uint8_t *payload, size_t plen);
static void appq_push(vlink_session *s, uint8_t type, const void *data, size_t len);
static void chan_maybe_release(struct vlink_stream *st);
static void chan_flush_updates(struct vlink_stream *st);
static void put_be64(uint8_t *p, uint64_t v);

static uint64_t default_now(void *ctx) {
    (void)ctx;
    return vl_monotonic_ms();
}

static uint64_t node_now(vlink_node *n) {
    if (n->cfg.now_ms) return n->cfg.now_ms(n->cfg.now_ctx);
    return default_now(NULL);
}

/* Default source: the platform CSPRNG, not random(). CIDs and handshake
 * ephemerals both come from here. */
static uint64_t node_rng(vlink_node *n) {
    uint64_t v = 0;
    if (n->cfg.rng_next) return n->cfg.rng_next(n->cfg.rng_ctx);
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    arc4random_buf(&v, sizeof v);
#elif defined(_WIN32) || defined(ESP_PLATFORM)
    if (vl_random_bytes(&v, sizeof v) != 0) v = 0;
#elif defined(__linux__)
    {
        FILE *f = fopen("/dev/urandom", "rb");
        if (f) {
            if (fread(&v, 1, sizeof v, f) != sizeof v) v = 0;
            fclose(f);
        }
    }
#endif
    if (v == 0) {
#ifdef _WIN32
        v = ((uint64_t)rand() << 32) ^ (uint64_t)rand() ^ vl_monotonic_ms();
#else
        v = (uint64_t)random();
        v = (v << 32) ^ (uint64_t)random();
#endif
    }
    return v;
}

static uint64_t node_rng_fn(void *ctx) { return node_rng((vlink_node *)ctx); }

static void build_probe(uint8_t out[PROBE_LEN]) {
    memset(out, 0, PROBE_LEN);
    memcpy(out, "PLV2", 4);
    out[12] = 0xff;
    out[13] = 0xff;
    out[14] = 0xff;
    out[15] = 0xff;
    out[19] = 3; /* version */
}

#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
static int relay_send(vlink_session *s, const uint8_t *pkt, size_t len);
#endif
static void session_send(void *ctx, const uint8_t *pkt, size_t len) {
    vlink_session *s = (vlink_session *)ctx;
    const vl_endpoint *to = &s->peer;
    int idx = vlink_conn_tx_path(s->conn);
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (s->relay_only && vlink_conn_path_id(s->conn, idx) != VLINK_PATH_RELAY_ID &&
        (idx != 0 || !s->direct_until || node_now(s->node) >= s->direct_until)) return;
#endif
    if (s->tcp_only && (s->carrier == NULL || idx != s->tcp_path_idx)) return;
    if (s->carrier != NULL && (s->tcp_path_idx < 0 || idx == s->tcp_path_idx)) {
        if (!tcp_queue_frame(s, pkt, len) && (unsigned)idx < 4) s->sent_packets[idx]++;
        return;
    }
    /* Connection slots also include stream carriers, unlike the UDP table. */
    uint32_t id = vlink_conn_path_id(s->conn, idx);
    if (id == VLINK_PATH_TCP_ID) return;
    if (id == VLINK_PATH_RELAY_ID) {
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
        if (relay_send(s, pkt, len)) s->sent_packets[idx]++;
#endif
        return;
    }
    for (int i = 0; i < s->npaths; i++) {
        if (s->paths[i].id == id) { to = &s->paths[i].addr; break; }
    }
    {
        ssize_t n = sendto(s->node->fd, pkt, len, 0, (const struct sockaddr *)to, ep_len(to));
        if (n == (ssize_t)len && (unsigned)idx < 4) s->sent_packets[idx]++;
    }
}

static uint64_t carrier_expiry(const struct tcp_conn *tc) {
    /* Non-OPEN carriers face a hard handshake deadline from created_ms (anti-Slowloris). */
    if (!tc->bound || !tc->bound->conn || vlink_conn_state(tc->bound->conn) != VLINK_CONN_OPEN) {
        uint64_t anchor = tc->created_ms ? tc->created_ms : tc->last_ms;
        return anchor + VLINK_TCP_IDLE_UNBOUND_MS + 1;
    }
    uint64_t idle = tc->last_ms + VLINK_TCP_IDLE_MS + 1;
    uint64_t grace = vl_conn_wake_deadline(tc->bound->conn);
    return grace > idle ? grace : idle;
}

static int carrier_live(const struct tcp_conn *tc) {
    return tc->fd >= 0 || tc->io.read != NULL;
}

static void carrier_release(struct tcp_conn *tc) {
    int fd = tc->fd;
    vlink_carrier_io io = tc->io;
    tc->fd = -1;
    tc->io = (vlink_carrier_io){0};
    tc->bound = NULL;
    tc->rlen = tc->last_ms = tc->created_ms = 0;
    if (fd >= 0) vl_sock_close(fd);
    if (io.close) io.close(io.ctx);
}

static void tcp_touch(vlink_session *s) {
    struct tcp_conn *tc = s->carrier;
    if (tc) tc->last_ms = node_now(s->node);
}

/* 1 while the carrier still has a backlog to drain. */
static int tcp_backlogged(const vlink_session *s) {
    return s->carrier != NULL && (s->tcp_outlen > 0 || s->tcp_paused);
}

static int tcp_bind_session(vlink_session *s, struct tcp_conn *tc, int make_active, int verify) {
    if (!s) return -1;
    if (!s->tcp_out && s->tcp_outcap == 0) {
        size_t cap = (s->node && s->node->low_memory) ? TCP_OUT_CAP_LOWMEM : TCP_OUT_CAP;
        s->tcp_out = (uint8_t *)malloc(cap);
        s->tcp_outcap = s->tcp_out ? cap : 0;
    }
    if (!s->tcp_out) return -1;
    s->carrier = tc;
    s->tcp_out_start = 0;
    s->tcp_outlen = 0;
    s->tcp_paused = 0;
    s->tcp_path_idx = -1;
    if (s->conn) {
        int i;
        /* The carrier becomes a path of the connection (already authenticated by
         * the session's keys), so traffic follows vlink_conn_tx_path() and can
         * move between UDP and TCP without a new handshake. */
        if (verify) {
            if (vlink_conn_path_add_pending(s->conn, VLINK_PATH_TCP_ID)) return -1;
            uint64_t now = node_now(s->node);
            s->tcp_verify_until = now > UINT64_MAX - 1500 ? UINT64_MAX : now + 1500;
        } else if (vlink_conn_path_add_trusted(s->conn, VLINK_PATH_TCP_ID) != 0) return -1;
        for (i = 0; i < vlink_conn_path_count(s->conn); i++) {
            if (vlink_conn_path_id(s->conn, i) == VLINK_PATH_TCP_ID) s->tcp_path_idx = i;
        }
        /* TCP already retransmits, so anything this layer "loses" on that path is
         * a misdetection: keep the retransmissions but stop cutting the window
         * while the TCP carrier is the one in use. */
        vlink_conn_set_reliable_path(s->conn, 1, s->tcp_path_idx);
        /* A carrier that created the session is the only way out; a carrier
         * attached to an existing session leaves the choice to the policy. */
        if (make_active) {
            s->tcp_only = 1;
            (void)vlink_conn_path_use(s->conn, VLINK_PATH_TCP_ID);
            (void)vlink_conn_path_drop(s->conn, 0);
        }
    }
    tc->last_ms = node_now(s->node);
    return 0;
}

static ssize_t carrier_result(ptrdiff_t n, size_t cap) {
    if (n >= 0 && (size_t)n <= cap) return (ssize_t)n;
    errno = n == VLINK_E_WOULD_BLOCK ? EAGAIN : EIO;
    return -1;
}

static ssize_t carrier_write(struct tcp_conn *tc, const void *buf, size_t len) {
    if (tc->io.write) {
        if (!tc->writes_left) { errno = EAGAIN; return -1; }
        tc->writes_left--;
        ssize_t n = carrier_result(tc->io.write(tc->io.ctx, buf, len), len);
        if (n != 0) return n;
        errno = EPIPE;
        return -1;
    }
    int fd = tc->fd;
#ifdef MSG_NOSIGNAL
    return send(fd, buf, len, MSG_NOSIGNAL);
#else
    return vl_sock_write(fd, buf, len);
#endif
}

static int tcp_queue_frame(vlink_session *s, const uint8_t *pkt, size_t len) {
    uint8_t frame[4 + 2048];
    size_t total;
    if (!s || s->carrier == NULL || len > 2048) return -1;
    tcp_flush_session(s);
    if (s->carrier == NULL) return -1; /* the flush dropped the carrier */
    frame[0] = (uint8_t)(len >> 24);
    frame[1] = (uint8_t)(len >> 16);
    frame[2] = (uint8_t)(len >> 8);
    frame[3] = (uint8_t)len;
    memcpy(frame + 4, pkt, len);
    total = len + 4;
    if (s->tcp_outlen > 0 || len >= 600) {
        if (s->tcp_outlen + total > s->tcp_outcap) {
            tcp_drop(s, "queue-overflow");
            return -1;
        }
        if (s->tcp_out_start + s->tcp_outlen + total > s->tcp_outcap) {
            memmove(s->tcp_out, s->tcp_out + s->tcp_out_start, s->tcp_outlen);
            s->tcp_out_start = 0;
        }
        memcpy(s->tcp_out + s->tcp_out_start + s->tcp_outlen, frame, total);
        s->tcp_outlen += total;
        if (s->tcp_outlen >= session_tcp_highwater(s)) s->tcp_paused = 1;
        if (s->tcp_outlen >= TCP_OUT_BATCH) tcp_flush_session(s);
        return 0;
    }
    {
        ssize_t n;
        n = carrier_write(s->carrier, frame, total);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                memcpy(s->tcp_out, frame, total);
                s->tcp_outlen = total;
                return 0;
            }
            tcp_note("write-error", "queue", s->carrier->fd, errno);
            tcp_drop(s, "queue-write");
            return -1;
        }
        tcp_touch(s);
        if ((size_t)n < total) {
            memcpy(s->tcp_out, frame + n, total - (size_t)n);
            s->tcp_outlen = total - (size_t)n;
            if (s->tcp_outlen >= session_tcp_highwater(s)) s->tcp_paused = 1;
        }
    }
    return 0;
}

static void tcp_flush_session(vlink_session *s) {
    if (s->tcp_paused && s->tcp_outlen < session_tcp_highwater(s) / 2) s->tcp_paused = 0;
    while (s->carrier != NULL && s->tcp_outlen > 0) {
        ssize_t n;
        n = carrier_write(s->carrier, s->tcp_out + s->tcp_out_start, s->tcp_outlen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            tcp_note("write-error", "flush", s->carrier->fd, errno);
            tcp_drop(s, "flush-write");
            return;
        }
        tcp_touch(s);
        if ((size_t)n >= s->tcp_outlen) {
            s->tcp_out_start = 0;
            s->tcp_outlen = 0;
            return;
        }
        s->tcp_out_start += (size_t)n;
        s->tcp_outlen -= (size_t)n;
    }
}

/* Close an owned carrier and its bound session. */
static void tcp_conn_close(vlink_node *node, struct tcp_conn *tc) {
    vlink_session *s = tc->bound;
    (void)node;
    carrier_release(tc);
    if (s) {
        s->carrier = NULL;
        s->tcp_outlen = 0;
        s->tcp_paused = 0;
        if (s->conn) vlink_conn_close(s->conn, 0x07, "tcp-closed");
    }
}

/* VLINK_DEBUG_TCP=1 prints why a carrier connection went away. Off by default:
 * a carrier can die for ordinary reasons (peer closed, network change). */
static void tcp_note(const char *what, const char *why, int fd, int err) {
    static int enabled = -1; /* this runs per frame: look the env var up once */
    if (enabled < 0) enabled = getenv("VLINK_DEBUG_TCP") != NULL;
    if (!enabled) return;
    fprintf(stderr, "vlink: tcp %s (%s) fd=%d errno=%d\n", what, why, fd, err);
}

static void retry_cancel(vlink_session *s) {
    s->automatic_tcp = 0;
    s->maintain_tcp = 0;
    s->tcp_verify_until = 0;
    if (s->retry_fd >= 0) vl_sock_close(s->retry_fd);
    s->retry_fd = -1;
    s->retry_port = 0;
    s->retry_at = 0;
    s->retry_delay = 0;
}

static void retry_schedule(vlink_session *s, uint64_t now) {
    if (!s->retry_port || vlink_session_get_state(s) != VLINK_OPEN) return;
    if (s->attached_at && now >= s->attached_at + 30000) s->retry_delay = 0;
    s->attached_at = 0;
    int metered = s->automatic_tcp && (s->node->network & VLINK_NET_METERED);
    s->retry_delay = s->retry_delay ? s->retry_delay * 2 : (metered ? 5000 : 1000);
    unsigned ceiling = metered ? 60000 : 30000;
    if (s->retry_delay > ceiling) s->retry_delay = ceiling;
    s->retry_at = now + s->retry_delay;
    if (getenv("VLINK_DEBUG_TCP")) fprintf(stderr, "vlink: retry in %u ms\n", (unsigned)s->retry_delay);
}

static int standby_paused(const vlink_session *s) {
    unsigned pause = VLINK_NET_CONSTRAINED | VLINK_NET_LOW_POWER | VLINK_NET_UNAVAILABLE;
    return s->automatic_tcp && (s->node->activity != VLINK_ACTIVITY_INTERACTIVE || (s->node->network & pause));
}

static int retry_wait(vlink_session *s, uint64_t now, int timeout) {
    if (!s->retry_at || (s->retry_fd < 0 && standby_paused(s))) return timeout;
    uint64_t wait = now >= s->retry_at ? 0 : s->retry_at - now;
    if (wait > 30000) wait = 30000;
    return timeout < 0 || wait < (uint64_t)timeout ? (int)wait : timeout;
}

static void tcp_drop(vlink_session *s, const char *why) {
    s->tcp_verify_until = 0;
    struct tcp_conn *tc;
    int fd = s->carrier ? s->carrier->fd : -1;
    int err = errno;
    int keep = 0;
    tcp_note("drop", why, fd, err);
    tc = s->carrier;
    s->carrier = NULL;
    s->tcp_outlen = 0;
    s->tcp_paused = 0;
    /* Losing one carrier must not kill a session that still has another path:
     * take the path out of the running and keep going on what is left. */
    if (s->conn && !s->tcp_only && vlink_conn_path_drop(s->conn, VLINK_PATH_TCP_ID) == 0) {
        s->tcp_path_idx = -1;
        retry_schedule(s, node_now(s->node));
        keep = 1;
    }
    if (tc) {
        if (keep) {
            carrier_release(tc);
            return;
        }
        tcp_conn_close(s->node, tc);
        return;
    }
    if (s->conn && !keep) vlink_conn_close(s->conn, 0x07, "tcp-closed");
}

static vlink_session *session_new(vlink_node *n, int role, uint64_t local_cid, uint64_t peer_cid,
                                  const vl_endpoint *peer, const uint8_t *psk, uint8_t mode,
                                  const uint8_t *expect_pub) {
    vlink_session *s = NULL;
    int i;

    /* Reclaim a closed slot before refusing: a long-lived node sees many
     * short connections and must not run out of table entries. */
    for (i = 0; i < n->nsessions; i++) {
        if (n->sessions[i]->dead && !n->sessions[i]->pins) break;
    }
    if (i >= MAX_SESSIONS) {
        tcp_note("session-table-full", "session_new", -1, n->nsessions);
        return NULL;
    }
    /* Construct the replacement first. Failed allocations must not leave a
     * hole in the dense session table. */
    s = (vlink_session *)calloc(1, sizeof *s);
    if (!s) return NULL;
    s->node = n;
    s->role = role;
    s->created_seq = ++n->next_session_seq;
    s->peer = *peer;
    s->carrier = NULL;
    s->retry_fd = -1;
    s->paths[0].id = 0;
    s->paths[0].addr = *peer;
    s->npaths = 1;
    {
        s->framed = n->service_cb != NULL;
#ifndef VLINK_OMIT_FORWARD
        for (int k = 0; k < MAX_FWD_SERVICES; k++) {
            if (n->services[k].used) s->framed = 1;
        }
#endif
    }
    if (psk) memcpy(s->psk, psk, 32);
    if (expect_pub) {
        memcpy(s->expect_pub, expect_pub, 32);
        s->have_expect = 1;
    }
    if (psk && (mode == 0x02 || mode == 0x03)) s->pairing = 1;
    if (n->secure) {
        s->conn = vlink_conn_new_secure(role, local_cid, peer_cid,
                                        n->cfg.mtu ? n->cfg.mtu : VLINK_MAX_PACKET,
                                        vlink_identity_secret(n->identity), s->psk, mode,
                                        vlink_identity_name(n->identity), node_rng_fn, n);
    } else {
        s->conn = vlink_conn_new(role, local_cid, peer_cid,
                                 n->cfg.mtu ? n->cfg.mtu : VLINK_MAX_PACKET);
    }
    if (!s->conn) {
        free(s);
        return NULL;
    }
    /* Compatibility layer: start every session in legacy-safe 64 KiB / 1 MiB flow caps
     * until VLINK_MSG_CAPS confirms VLINK_CAP_ABS_FLOW on the peer. */
    vlink_conn_set_flow_caps(s->conn, VL_MUX_INITIAL_WINDOW,
                             n->low_memory ? (256u << 10) : VLINK_INITIAL_MAX_DATA);
    if (n->low_memory) vlink_conn_set_mux_mem_cap(s->conn, 512u << 10);
    s->last_state = VLINK_CONNECTING;
    if (i == n->nsessions) n->sessions[n->nsessions++] = s;
    else {
        session_release(n, n->sessions[i]);
        n->sessions[i] = s;
    }
    return s;
}

static vlink_session *find_by_local_cid(vlink_node *n, uint64_t cid) {
    int i;
    for (i = 0; i < n->nsessions; i++) {
        if (vlink_conn_local_cid(n->sessions[i]->conn) == cid) return n->sessions[i];
    }
    return NULL;
}

/* ---- public ---- */

static vlink_node *node_create(const vlink_config *cfg, char *err, size_t err_len,
                               int external, int disable_udp, int reuse_port, int low_memory);

static vlink_result open_options(const vlink_options *options, vlink_node **out, int external) {
    char reason[64] = {0};
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!options || options->struct_size < offsetof(vlink_options, config) + sizeof(vlink_config))
        return VLINK_E_INVALID_ARGUMENT;
    if (options->version != 1) return VLINK_E_UNSUPPORTED;
    const vlink_config *cfg = &options->config;
    int disable_udp = 0, reuse_port = 0, low_memory = 0;
    if (options->struct_size >= offsetof(vlink_options, disable_udp) + sizeof(options->disable_udp)) {
        disable_udp = options->disable_udp != 0;
    }
    if (options->struct_size >= offsetof(vlink_options, reuse_port) + sizeof(options->reuse_port)) {
        reuse_port = options->reuse_port != 0;
    }
    if (options->struct_size >= offsetof(vlink_options, low_memory_profile) + sizeof(options->low_memory_profile)) {
        low_memory = options->low_memory_profile != 0;
    }
    if (external && (cfg->bind_addr || cfg->listen_port || cfg->tcp_port || cfg->discovery_port ||
                     !cfg->identity_home || cfg->insecure_no_aead)) return VLINK_E_INVALID_ARGUMENT;
    *out = node_create(cfg, reason, sizeof reason, external, disable_udp, reuse_port, low_memory);
    if (*out) return VLINK_OK;
    return reason[0] ? vlink_result_from_reason(reason) : VLINK_E_NO_MEMORY;
}

vlink_result vlink_open(const vlink_options *options, vlink_node **out) {
    return open_options(options, out, 0);
}

vlink_result vlink_carrier_open(const vlink_options *options, vlink_node **out) {
    return open_options(options, out, 1);
}

vlink_node *vlink_node_open(const vlink_config *cfg, char *err, size_t err_len) {
    return node_create(cfg, err, err_len, 0, 0, 0, 0);
}

static vlink_node *node_create(const vlink_config *cfg, char *err, size_t err_len,
                               int external, int disable_udp, int reuse_port, int low_memory) {
    vlink_node *n;
    vl_endpoint addr;
    socklen_t alen = sizeof addr;
    int one = 1;

    if (!cfg) return NULL;
    if (!cfg->identity_home && !cfg->insecure_no_aead) {
        if (err && err_len) snprintf(err, err_len, "identity-required");
        return NULL;
    }
    const char *bind_host = cfg->bind_addr ? cfg->bind_addr : "0.0.0.0";
    if (!ep_parse(&addr, bind_host, cfg->listen_port) ||
        (addr.sa.sa_family == AF_INET6 && (IN6_IS_ADDR_V4MAPPED(&addr.v6.sin6_addr) ||
                                          IN6_IS_ADDR_MULTICAST(&addr.v6.sin6_addr))) ||
        (addr.sa.sa_family == AF_INET && (ntohl(addr.v4.sin_addr.s_addr) >= 0xe0000000u))) {
        if (err && err_len) snprintf(err, err_len, "bad-address");
        return NULL;
    }

    n = (vlink_node *)calloc(1, sizeof *n);
    if (!n) return NULL;
    n->cfg = *cfg;
    n->cfg.bind_addr = n->cfg.identity_home = n->cfg.identity_name = NULL;
    n->cfg.psk = NULL;
    n->tcp_fd = -1;
    {
        int i;
        for (i = 0; i < MAX_TCP_CONNS; i++) n->tcp[i].fd = -1;
    }
    if (cfg->psk) memcpy(n->psk, cfg->psk, 32);
    if (cfg->identity_home) {
        n->identity = vlink_identity_open(cfg->identity_home,
                                          cfg->identity_name ? cfg->identity_name : "verylink",
                                          node_rng_fn, n, err, err_len);
        if (!n->identity) {
            free(n);
            return NULL;
        }
        n->secure = 1;
        vlink_identity_pub_hex(n->identity, n->pub_hex);
    }

    n->low_memory = low_memory ? 1 : 0;
    n->fd = -1;
    if (external) return n;
    n->family = addr.sa.sa_family;
    n->dual = n->family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&addr.v6.sin6_addr);
    if (!disable_udp) {
        n->fd = socket(n->family, SOCK_DGRAM, 0);
        if (n->fd < 0) {
            vlink_node_close(n);
            if (err && err_len) snprintf(err, err_len, "socket");
            return NULL;
        }
        setsockopt(n->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
        if (reuse_port) (void)setsockopt(n->fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
        (void)vl_sock_set_nonblock(n->fd);

        if (ep_bind(n->fd, &addr, n->dual) != 0) {
            vlink_node_close(n);
            if (err && err_len) snprintf(err, err_len, "bind");
            return NULL;
        }
        if (getsockname(n->fd, &addr.sa, &alen) == 0)
            n->port = ntohs(n->family == AF_INET6 ? addr.v6.sin6_port : addr.v4.sin_port);
    }

    if (cfg->tcp_port) {
        int tfd = socket(n->family, SOCK_STREAM, 0);
        vl_endpoint ta = addr;
        int one_t = 1;
        if (tfd < 0) {
            vlink_node_close(n);
            if (err && err_len) snprintf(err, err_len, "tcp-socket");
            return NULL;
        }
#ifdef _WIN32
        if (setsockopt(tfd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &one_t, sizeof one_t)) {
            vl_sock_close(tfd);
            vlink_node_close(n);
            if (err && err_len) snprintf(err, err_len, "tcp-exclusive");
            return NULL;
        }
#else
        setsockopt(tfd, SOL_SOCKET, SO_REUSEADDR, &one_t, sizeof one_t);
#endif
#ifdef SO_REUSEPORT
        if (reuse_port && setsockopt(tfd, SOL_SOCKET, SO_REUSEPORT, &one_t, sizeof one_t) == 0)
            n->reuse_port = 1;
#else
        (void)reuse_port;
#endif
        (void)vl_sock_set_nonblock(tfd);
        {
            int snd = 256 << 10;
            (void)setsockopt(tfd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof snd);
        }
        if (n->family == AF_INET6) ta.v6.sin6_port = htons(cfg->tcp_port);
        else ta.v4.sin_port = htons(cfg->tcp_port);
        if (ep_bind(tfd, &ta, n->dual) != 0 || listen(tfd, 16) != 0) {
            vl_sock_close(tfd);
            vlink_node_close(n);
            if (err && err_len) snprintf(err, err_len, "tcp-bind");
            return NULL;
        }
        n->tcp_fd = tfd;
    }
    return n;
}


vlink_link **vl_node_links(vlink_node *node, uint64_t *now) {
    if (node->polling) return NULL;
    if (now) *now = node_now(node);
    return &node->links;
}

void vlink_node_close(vlink_node *node) {
    int i;
    if (!node || node->polling) return;
    while (node->links) vlink_link_close(node->links);
#ifndef VLINK_OMIT_PUNCH
    vlink_node_punch_cancel(node);
#endif
    while (node->races) vlink_dial_race_close(node->races);
    memset(node->pending_secret, 0, sizeof node->pending_secret);
    node->pending_valid = 0;
#ifndef VLINK_OMIT_FORWARD
    {
        int k;
        for (k = 0; k < MAX_FWD_LISTENS; k++) {
            if (node->listens[k].used) {
                vl_sock_close(node->listens[k].fd);
                node->listens[k].used = 0;
            }
        }
        for (k = 0; k < MAX_FWD_CONNS; k++) fwd_conn_close(&node->conns[k]);
    }
#endif
    for (i = 0; i < node->nsessions; i++) {
        if (node->sessions[i]) {
            session_release(node, node->sessions[i]);
            node->sessions[i] = NULL;
        }
    }
    {
        int k;
        if (node->tcp_fd >= 0) vl_sock_close(node->tcp_fd);
        for (k = 0; k < MAX_TCP_CONNS; k++) {
            carrier_release(&node->tcp[k]);
        }
    }
    if (node->fd >= 0) vl_sock_close(node->fd);
    if (node->identity) vlink_identity_close(node->identity);
    free(node);
}

#define WATCH_CAP (3 + MAX_TCP_CONNS + 2 * MAX_SESSIONS + MAX_FWD_LISTENS + MAX_FWD_CONNS)
struct watch_set {
    struct pollfd fds[WATCH_CAP];
    int responder;
    int listener, tcp[MAX_TCP_CONNS], retry[MAX_SESSIONS];
};

static int collect_watches(vlink_node *node, struct watch_set *set) {
    int n = 0;
    if (node->fd >= 0) set->fds[n++] = (struct pollfd){node->fd, POLLIN, 0};
    set->listener = -1;
    if (node->tcp_fd >= 0) {
        set->listener = n;
        set->fds[n++] = (struct pollfd){node->tcp_fd, POLLIN, 0};
    }
    for (int i = 0; i < MAX_TCP_CONNS; i++) {
        struct tcp_conn *tc = &node->tcp[i];
        set->tcp[i] = -1;
        if (tc->fd < 0) continue;
        short events = POLLIN;
        if (tc->bound && tcp_backlogged(tc->bound)) events |= POLLOUT;
        set->tcp[i] = n;
        set->fds[n++] = (struct pollfd){tc->fd, events, 0};
    }
    for (int i = 0; i < node->nsessions; i++) {
        int fd = node->sessions[i]->retry_fd;
        set->retry[i] = -1;
        if (fd < 0) continue;
        set->retry[i] = n;
        set->fds[n++] = (struct pollfd){fd, POLLOUT, 0};
    }
#ifndef VLINK_OMIT_FORWARD
    for (int i = 0; i < MAX_FWD_LISTENS; i++) {
        if (node->listens[i].used)
            set->fds[n++] = (struct pollfd){node->listens[i].fd, POLLIN, 0};
    }
    for (int i = 0; i < MAX_FWD_CONNS; i++) {
        struct fwd_conn *fc = &node->conns[i];
        if (!fc->used || fc->fd < 0) continue;
        short events = !fc->connected || fc->out_len ? POLLOUT : 0;
        if (fc->connected && !fc->eof_in && !fc->in_len) events |= POLLIN;
        if (events) set->fds[n++] = (struct pollfd){fc->fd, events, 0};
    }
#endif
    return n;
}

int vlink_node_watches(vlink_node *node, vlink_watch *out, int cap) {
    struct watch_set set;
    if (!node || cap < 0 || (!out && cap)) return -1;
    int n = collect_watches(node, &set);
    for (int i = 0; i < n && i < cap; i++) {
        out[i].fd = set.fds[i].fd;
        out[i].events = ((set.fds[i].events & POLLIN) ? VLINK_IO_READ : 0u) |
                        ((set.fds[i].events & POLLOUT) ? VLINK_IO_WRITE : 0u);
    }
    return n;
}

int vlink_fds(vlink_node *node, int *fds, int cap) {
    struct watch_set set;
    int written = 0;
    if (!node || !fds || cap < 1) return 0;
    int n = collect_watches(node, &set);
    for (int i = 0; i < n && written < cap; i++) {
        if (set.fds[i].events & POLLIN) fds[written++] = set.fds[i].fd;
    }
    return written;
}

static int earlier_timeout(int best, uint64_t now, uint64_t due) {
    if (due <= now) return 0;
    uint64_t wait = due - now;
    if (best >= 0 && wait >= (uint64_t)best) return best;
    return wait > INT32_MAX ? INT32_MAX : (int)wait;
}

int vlink_next_timeout_ms(vlink_node *node) {
    uint64_t now;
    int best = -1;
    int i;

    if (!node) return -1;
    now = node_now(node);
    uint64_t link_due = vl_links_due(node->links);
    if (link_due != UINT64_MAX) best = earlier_timeout(best, now, link_due);
#ifndef VLINK_OMIT_PUNCH
    if (node->punch.q.status == VLINK_E_WOULD_BLOCK) best = earlier_timeout(best, now, node->punch.q.wake);
#endif
#ifndef VLINK_OMIT_STUN
    if (node->stun.status == VLINK_E_WOULD_BLOCK) best = earlier_timeout(best, now, node->stun.wake);
#endif
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (node->rv.status == VLINK_E_WOULD_BLOCK) best = earlier_timeout(best, now, node->rv.wake);
#endif
    for (vlink_dial_race *r = node->races; r; r = r->next) {
        if (r->status != VLINK_E_WOULD_BLOCK) continue;
        best = earlier_timeout(best, now, r->wake);
    }
    for (i = 0; i < node->nsessions; i++) {
        int t;
        vlink_session *s = node->sessions[i];
        if (s->dead) continue;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
        if (s->relay_role == RELAY_INNER || s->relay_role == RELAY_WAIT) {
            if (s->relay_role == RELAY_INNER && vlink_conn_handshake_done(s->conn))
                best = earlier_timeout(best, now, s->relay_probe);
            best = earlier_timeout(best, now, s->relay_until);
            if (s->direct_until) {
                best = earlier_timeout(best, now, s->direct_probe);
                best = earlier_timeout(best, now, s->direct_until);
            }
        }
#endif
        if (node->handler && !s->private_attempt && !s->sas_active && s->last_state == VLINK_OPEN &&
            (!s->event_open || (!s->dedicated && !s->event_readable && s->appq_len) ||
             s->event_path != vlink_conn_path_id(s->conn, vlink_conn_path_active(s->conn)))) return 0;
        if (s->drain_pending && !s->private_attempt && !s->sas_active && !s->dial_deadline &&
            session_has_room(s)) return 0;
        if (s->dial_connecting) {
            t = 1000;
        } else if (s->probe_pending && vlink_session_get_state(s) == VLINK_CONNECTING) {
            uint64_t due = s->probe_at + 500;
            t = due <= now ? 0 : (int)(due - now);
        } else {
            t = vlink_conn_timeout_ms(s->conn, now);
            if (vlink_session_get_state(s) == VLINK_CLOSED) return 0;
            /* Periodic path policy and idle probes also need a quiet wakeup. */
            if (t < 0 || t > 1000) t = 1000;
        }
        t = retry_wait(s, now, t);
        if (s->tcp_verify_until) t = earlier_timeout(t, now, s->tcp_verify_until);
        if (s->dial_deadline) {
            uint64_t due = s->fallback_at ? s->fallback_at : s->dial_deadline;
            if (now >= due) return 0;
            if (t < 0 || due - now < (uint64_t)t) t = (int)(due - now);
        }
        if (t == 0) return 0;
        if (t > 0 && (best < 0 || t < best)) best = t;
    }
    for (i = 0; i < MAX_TCP_CONNS; i++) {
        struct tcp_conn *tc = &node->tcp[i];
        if (!carrier_live(tc)) continue;
        if (tc->io.read && (best < 0 || best > 10)) best = 10;
        uint64_t due = carrier_expiry(tc);
        int t = due <= now ? 0 : (int)(due - now);
        if (best < 0 || t < best) best = t;
    }
#ifndef VLINK_OMIT_FORWARD
    /* Bridges can also have buffered stream work without fd readiness. */
    {
        int busy = 0;
        for (i = 0; i < MAX_FWD_LISTENS; i++) {
            if (node->listens[i].used) busy = 1;
        }
        for (i = 0; i < MAX_FWD_CONNS; i++) {
            if (node->conns[i].used) busy = 1;
        }
        if (busy && (best < 0 || best > 20)) best = 20;
    }
#endif
    /* Fallback for legacy read-only hosts. */
    for (i = 0; i < node->nsessions; i++) {
        if (node->sessions[i] && tcp_backlogged(node->sessions[i]) && (best < 0 || best > 5))
            best = 5;
    }
    return best;
}

static void node_random(vlink_node *n, uint8_t *out, size_t len) {
    size_t i;
    for (i = 0; i + 8 <= len; i += 8) {
        uint64_t r = node_rng(n);
        memcpy(out + i, &r, 8);
    }
    if (i < len) {
        uint64_t r = node_rng(n);
        memcpy(out + i, &r, len - i);
    }
}

#if !defined(VLINK_OMIT_STUN) || !defined(VLINK_OMIT_RENDEZVOUS_CLIENT) || !defined(VLINK_OMIT_PUNCH)
static void query_tick(vlink_node *node, struct udp_query *q, uint64_t now) {
    if (q->status != VLINK_E_WOULD_BLOCK || now < q->wake) return;
    if (now >= q->deadline) {
        q->status = VLINK_E_TIMEOUT;
        return;
    }
    ssize_t sent = sendto(node->fd, q->request, q->len, 0, &q->server.sa, ep_len(&q->server));
    if (sent != (ssize_t)q->len) {
        if (sent >= 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
            q->status = VLINK_E_IO;
            return;
        }
    }
    uint32_t delay = 500u << q->sends;
#ifndef VLINK_OMIT_PUNCH
    if (q == &node->punch.q) delay = 100u << q->sends;
#endif
    q->sends++;
    q->wake = q->sends >= 7 || q->deadline - now <= delay ? q->deadline : now + delay;
}

static vlink_result query_server(vlink_node *node, const vlink_endpoint *server, vl_endpoint *dst) {
    if (!node || !server || !server->port) return VLINK_E_INVALID_ARGUMENT;
    if (!node->secure || node->fd < 0) return VLINK_E_UNSUPPORTED;
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    if (!ep_import(dst, server) || !race_unicast(dst) || !ep_for_udp(dst, node->family, node->dual))
        return VLINK_E_INVALID_ARGUMENT;
    return VLINK_OK;
}

static vlink_result query_init(vlink_node *node, struct udp_query *q, const vlink_endpoint *server,
                               uint32_t timeout_ms) {
    if (!timeout_ms) return VLINK_E_INVALID_ARGUMENT;
    vl_endpoint dst;
    vlink_result rc = query_server(node, server, &dst);
    if (rc) return rc;
    if (q->sends) return VLINK_E_WOULD_BLOCK;
    uint64_t now = node_now(node);
    if (now > UINT64_MAX - timeout_ms) return VLINK_E_INVALID_ARGUMENT;
    *q = (struct udp_query){.server = dst, .status = VLINK_E_WOULD_BLOCK,
                            .wake = now, .deadline = now + timeout_ms};
    return VLINK_OK;
}

#if !defined(VLINK_OMIT_STUN) || !defined(VLINK_OMIT_RENDEZVOUS_CLIENT)
static vlink_result query_take(vlink_node *node, struct udp_query *q, vlink_endpoint *out, vlink_result idle) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    if (!q->sends) return idle;
    vlink_result rc = q->status;
    if (rc == VLINK_E_WOULD_BLOCK) return rc;
    if (!rc) *out = q->mapped;
    memset(q, 0, sizeof *q);
    return rc;
}
#endif
#endif

#ifndef VLINK_OMIT_PUNCH
/* VHP2: magic | kind | challenge[12] | keyed BLAKE2b-256. The ordered
 * identities belong to the MAC input only; no device identifier on wire. */
enum { PUNCH_HEADER = 17, PUNCH_SIZE = PUNCH_HEADER + 32 };
static void punch_mac(vlink_node *n, const uint8_t *header, int inbound, uint8_t tag[32]) {
    uint8_t data[PUNCH_HEADER + 64];
    const uint8_t *local = vlink_identity_pub(n->identity);
    memcpy(data, header, PUNCH_HEADER);
    memcpy(data + PUNCH_HEADER, inbound ? n->punch.peer : local, 32);
    memcpy(data + PUNCH_HEADER + 32, inbound ? local : n->punch.peer, 32);
    crypto_blake2b_keyed(tag, 32, n->punch.secret, 32, data, sizeof data);
}

void vlink_node_punch_cancel(vlink_node *n) {
    if (n) crypto_wipe(&n->punch, sizeof n->punch);
}

static void punch_tick(vlink_node *n, uint64_t now) {
    struct udp_query *q = &n->punch.q;
    if (q->status != VLINK_E_WOULD_BLOCK) return;
    if (!vlink_identity_has_peer(n->identity, n->punch.peer)) q->status = VLINK_E_NOT_PAIRED;
    else query_tick(n, q, now);
    if (q->status != VLINK_E_WOULD_BLOCK) crypto_wipe(n->punch.secret, 32);
}

vlink_result vlink_node_punch_start(vlink_node *n, const char *id, const vlink_endpoint *candidate,
                                    const uint8_t secret[32], uint32_t timeout_ms) {
    uint8_t peer[32];
    if (!n || !id || !secret || !crypto_verify32(secret, (const uint8_t[32]){0}) ||
        timeout_ms > 10000 || vlink_identity_parse_id(id, peer)) return VLINK_E_INVALID_ARGUMENT;
    if (!n->secure || !n->identity) return VLINK_E_UNSUPPORTED;
    if (!vlink_identity_has_peer(n->identity, peer)) return VLINK_E_NOT_PAIRED;
    struct udp_query *q = &n->punch.q;
    vlink_result rc = query_init(n, q, candidate, timeout_ms);
    if (rc) return rc;
    memcpy(n->punch.peer, peer, 32);
    memcpy(n->punch.secret, secret, 32);
    memcpy(q->request, "VHP2", 4);
    q->request[4] = 0;
    node_random(n, q->request + 5, 12);
    punch_mac(n, q->request, 0, q->request + PUNCH_HEADER);
    q->len = PUNCH_SIZE;
    punch_tick(n, q->wake);
    if (q->status == VLINK_E_WOULD_BLOCK) return VLINK_OK;
    rc = q->status;
    vlink_node_punch_cancel(n);
    return rc;
}

static int punch_receive(vlink_node *n, const vl_endpoint *from, const uint8_t *buf, size_t len) {
    if (len < 4 || memcmp(buf, "VHP2", 4)) return 0;
    struct udp_query *q = &n->punch.q;
    if (len != PUNCH_SIZE || buf[4] > 1 || q->status != VLINK_E_WOULD_BLOCK ||
        !same_peer(&q->server, from) || node_now(n) >= q->deadline ||
        !vlink_identity_has_peer(n->identity, n->punch.peer)) return 1;
    uint8_t tag[32];
    punch_mac(n, buf, 1, tag);
    if (crypto_verify32(tag, buf + PUNCH_HEADER)) return 1;
    if (buf[4]) {
        if (!memcmp(buf + 5, q->request + 5, 12)) n->punch.confirmed = 1;
    } else if (n->punch.replies < 7) {
        uint8_t reply[PUNCH_SIZE];
        memcpy(reply, buf, PUNCH_HEADER);
        reply[4] = 1;
        punch_mac(n, reply, 0, reply + PUNCH_HEADER);
        if (sendto(n->fd, reply, sizeof reply, 0, &from->sa, ep_len(from)) == (ssize_t)sizeof reply)
            n->punch.replies++;
    }
    if (n->punch.confirmed && n->punch.replies) {
        q->status = VLINK_OK;
        crypto_wipe(n->punch.secret, 32);
    }
    return 1;
}

vlink_result vlink_node_punch_take(vlink_node *n) {
    if (!n) return VLINK_E_INVALID_ARGUMENT;
    if (n->polling) return VLINK_E_WOULD_BLOCK;
    struct udp_query *q = &n->punch.q;
    if (!q->sends) return VLINK_E_CLOSED;
    vlink_result rc = q->status;
    if (rc == VLINK_E_WOULD_BLOCK) return rc;
    if (!rc && !vlink_identity_has_peer(n->identity, n->punch.peer)) rc = VLINK_E_NOT_PAIRED;
    vlink_node_punch_cancel(n);
    return rc;
}
#endif

#ifndef VLINK_OMIT_STUN
vlink_result vlink_node_stun_start(vlink_node *node, const vlink_endpoint *server, uint32_t timeout_ms) {
    if (!node) return VLINK_E_INVALID_ARGUMENT;
    struct udp_query *q = &node->stun;
    vlink_result rc = query_init(node, q, server, timeout_ms);
    if (rc) return rc;
    uint8_t txid[VLINK_STUN_TXID];
    node_random(node, txid, sizeof txid);
    q->len = vlink_stun_build_request(q->request, sizeof q->request, txid);
    query_tick(node, q, q->wake);
    return q->status == VLINK_E_WOULD_BLOCK ? VLINK_OK : q->status;
}

static int stun_receive(vlink_node *node, const vl_endpoint *from, const uint8_t *buf, size_t len) {
    struct udp_query *q = &node->stun;
    if (len < 20 || buf[0] != 1 || buf[1] != 1 || memcmp(buf + 4, "\x21\x12\xa4\x42", 4)) return 0;
    if (q->status != VLINK_E_WOULD_BLOCK || !same_peer(&q->server, from) || node_now(node) >= q->deadline) return 1;
    vlink_endpoint mapped;
    vl_endpoint addr;
    if (!vlink_stun_parse_endpoint(buf, len, q->request + 8, &mapped) && mapped.port &&
        ep_import(&addr, &mapped) && race_unicast(&addr)) {
        q->mapped = mapped;
        q->status = VLINK_OK;
    }
    return 1;
}

void vlink_node_stun_cancel(vlink_node *node) {
    if (node) memset(&node->stun, 0, sizeof node->stun);
}

vlink_result vlink_node_stun_take(vlink_node *node, vlink_endpoint *mapped) {
    return node ? query_take(node, &node->stun, mapped, VLINK_E_NOT_FOUND) : VLINK_E_INVALID_ARGUMENT;
}
#endif

#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
static vlink_result coord_check(vlink_session *s, const uint8_t id[32]) {
    vlink_peer peer;
    vlink_result rc = vlink_session_peer(s, &peer);
    if (rc) return rc;
    return memcmp(peer.pub, id, 32) ? VLINK_E_REJECTED : VLINK_OK;
}

void vlink_relay_stop(vlink_session *s) {
    if (s && s->relay_role == RELAY_WAIT) s->relay_role = RELAY_NONE;
    if (!s || !s->relay_other) return;
    vlink_session *other = s->relay_other;
    vlink_session *inner = s->relay_role == RELAY_INNER ? s : other;
    if (inner->relay_only) vlink_conn_close(inner->conn, 0x07, "relay-closed");
    else if (inner->relay_role == RELAY_INNER) (void)vlink_conn_path_drop(inner->conn, VLINK_PATH_RELAY_ID);
    s->relay_role = other->relay_role = RELAY_NONE;
    s->relay_other = other->relay_other = NULL;
}

static vlink_result relay_bind(vlink_session *a, const char *id_a, vlink_session *b,
                               const char *id_b, const uint8_t route[12], int bridge) {
    uint8_t pa[32], pb[32];
    if (!a || !b || a->node != b->node || !route || !memcmp(route, (uint8_t[12]){0}, 12) ||
        vlink_identity_parse_id(id_a, pa) || vlink_identity_parse_id(id_b, pb) || !memcmp(pa, pb, 32))
        return VLINK_E_INVALID_ARGUMENT;
    if (a->node->polling || a->relay_role || b->relay_role || b->owner || (bridge && a->owner))
        return VLINK_E_WOULD_BLOCK;
    vlink_result rc = coord_check(a, pa);
    if (!rc) rc = coord_check(b, pb);
    if (rc) return rc;
    if (!bridge) {
        if (a->tcp_only || !vlink_conn_path_validated(a->conn, 0)) return VLINK_E_UNSUPPORTED;
        if (vlink_conn_path_add_pending(a->conn, VLINK_PATH_RELAY_ID)) return VLINK_E_WOULD_BLOCK;
        uint64_t now = node_now(a->node);
        a->relay_probe = now;
        a->relay_until = now + 3500;
    } else a->framed = 1;
    b->framed = 1;
    a->relay_role = bridge ? RELAY_BRIDGE : RELAY_INNER;
    b->relay_role = bridge ? RELAY_BRIDGE : RELAY_LEG;
    a->relay_other = b;
    b->relay_other = a;
    memcpy(a->relay_route, route, 12);
    memcpy(b->relay_route, route, 12);
    return VLINK_OK;
}

vlink_result vlink_relay_bridge(vlink_session *a, const char *id_a, vlink_session *b,
                                const char *id_b, const uint8_t route[12]) {
    return relay_bind(a, id_a, b, id_b, route, 1);
}

vlink_result vlink_relay_attach(vlink_session *peer, const char *peer_id, vlink_session *via,
                                const char *relay_id, const uint8_t route[12]) {
    return relay_bind(peer, peer_id, via, relay_id, route, 0);
}

static vlink_session *relay_new(vlink_session *via, int role, uint64_t local, uint64_t remote) {
    vlink_node *node = via->node;
    vl_endpoint empty = {0};
    if (!local || !remote || find_by_local_cid(node, local)) return NULL;
    vlink_session *s = session_new(node, role, local, remote, &empty, node->psk, 1, via->relay_expected);
    if (!s) return NULL;
    s->relay_only = 1;
    s->private_attempt = role == VLINK_ROLE_ACCEPTOR;
    s->relay_role = RELAY_INNER;
    s->relay_other = via;
    via->relay_role = RELAY_LEG;
    via->relay_other = s;
    memcpy(s->relay_route, via->relay_route, 12);
    s->relay_until = via->relay_until;
    /* No direct endpoint. Reserve slot 0 but never send to it. The relay
     * slot routes handshake flights; admission still requires Noise. */
    (void)vlink_conn_path_add_trusted(s->conn, VLINK_PATH_RELAY_ID);
    (void)vlink_conn_path_use(s->conn, VLINK_PATH_RELAY_ID);
    (void)vlink_conn_path_drop(s->conn, 0);
    if (role == VLINK_ROLE_DIALER) {
        /* Keep application writes gated through the authenticated reply,
         * including the interval after sending Noise message three. */
        s->dial_deadline = s->relay_until;
        vlink_conn_defer_finish(s->conn);
        vlink_conn_begin_handshake(s->conn);
    }
    return s;
}

static vlink_result relay_start(vlink_session *via, const char *relay_id, const char *peer_id,
                                const uint8_t route[12], uint32_t timeout, vlink_session **out) {
    uint8_t relay[32], peer[32];
    if (!via || !route || !memcmp(route, (uint8_t[12]){0}, 12) || !timeout || timeout > 10000 ||
        (!out && !via->node->accept) || vlink_identity_parse_id(relay_id, relay) ||
        vlink_identity_parse_id(peer_id, peer) || !memcmp(relay, peer, 32)) return VLINK_E_INVALID_ARGUMENT;
    if (via->node->polling || via->relay_role || via->owner) return VLINK_E_WOULD_BLOCK;
    vlink_result rc = coord_check(via, relay);
    if (rc) return rc;
    if (!vlink_identity_has_peer(via->node->identity, peer)) return VLINK_E_NOT_PAIRED;
    uint64_t now = node_now(via->node);
    if (now > UINT64_MAX - timeout) return VLINK_E_INVALID_ARGUMENT;
    memcpy(via->relay_expected, peer, 32);
    memcpy(via->relay_route, route, 12);
    via->relay_until = now + timeout;
    if (out) {
        uint64_t local = node_rng(via->node), remote = node_rng(via->node);
        *out = relay_new(via, VLINK_ROLE_DIALER, local, remote);
        if (!*out) return VLINK_E_WOULD_BLOCK;
    } else via->relay_role = RELAY_WAIT;
    via->framed = 1;
    return VLINK_OK;
}

vlink_result vlink_relay_accept(vlink_session *via, const char *relay_id, const char *peer_id,
                                const uint8_t route[12], uint32_t timeout) {
    return relay_start(via, relay_id, peer_id, route, timeout, NULL);
}

vlink_result vlink_relay_dial(vlink_session *via, const char *relay_id, const char *peer_id,
                              const uint8_t route[12], uint32_t timeout, vlink_session **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    return relay_start(via, relay_id, peer_id, route, timeout, out);
}

static int relay_live(vlink_session *s) {
    vlink_peer p;
    if (s->relay_role == RELAY_WAIT)
        return !vlink_session_peer(s, &p) && vlink_identity_has_peer(s->node->identity, s->relay_expected);
    if (s->relay_other && (s->relay_only || s->relay_other->relay_only)) {
        vlink_session *inner = s->relay_only ? s : s->relay_other;
        return !vlink_session_peer(inner->relay_other, &p) && vlink_conn_state(inner->conn) != VLINK_CONN_CLOSED &&
               vlink_identity_has_peer(inner->node->identity, inner->expect_pub);
    }
    return s->relay_other && !vlink_session_peer(s, &p) && !vlink_session_peer(s->relay_other, &p);
}

vlink_result vlink_relay_try_udp(vlink_session *s, const vlink_endpoint *peer, uint32_t timeout_ms) {
    vl_endpoint addr;
    if (!s || !peer || !peer->port || !timeout_ms || timeout_ms > 10000 ||
        !ep_import(&addr, peer) || !race_unicast(&addr) ||
        !ep_for_udp(&addr, s->node->family, s->node->dual)) return VLINK_E_INVALID_ARGUMENT;
    if (s->node->polling || s->direct_until) return VLINK_E_WOULD_BLOCK;
    if (vlink_session_get_state(s) == VLINK_CLOSED) return VLINK_E_CLOSED;
    if (!s->relay_only || s->relay_role != RELAY_INNER) return VLINK_E_UNSUPPORTED;
    if (!s->relay_confirmed || s->last_state != VLINK_OPEN) return VLINK_E_WOULD_BLOCK;
    if (!relay_live(s)) return VLINK_E_NOT_PAIRED;
    uint64_t now = node_now(s->node);
    s->paths[0].addr = addr;
    s->direct_until = now + timeout_ms;
    s->direct_probe = now;
    return VLINK_OK;
}

static void relay_tick(vlink_session *s, uint64_t now) {
    if (!s->relay_role) return;
    if (s->direct_until && now >= s->direct_until) {
        (void)vlink_conn_path_drop(s->conn, 0);
        s->direct_until = 0;
        s->paths[0].addr = (vl_endpoint){0};
    }
    if (!relay_live(s) || ((s->relay_role == RELAY_INNER || s->relay_role == RELAY_WAIT) && now >= s->relay_until)) {
        if (s->relay_only) vlink_conn_close(s->conn, 0x07, "timeout");
        vlink_relay_stop(s);
    } else if (s->relay_role == RELAY_INNER && vlink_conn_handshake_done(s->conn) && now >= s->relay_probe) {
        (void)vlink_conn_path_probe(s->conn, VLINK_PATH_RELAY_ID, now ? now : 1);
        s->relay_probe = now + 1000;
    }
    if (s->relay_role == RELAY_INNER && s->direct_until && now >= s->direct_probe) {
        (void)vlink_conn_path_probe(s->conn, 0, now ? now : 1);
        s->direct_probe = now + 250;
    }
}

/* Loss at the bounded outer send queue is handled like a lost UDP packet by
 * the inner connection. Neither relay leg owns a second retransmit queue. */
static int relay_send(vlink_session *s, const uint8_t *pkt, size_t len) {
    uint8_t buf[12 + 2048];
    if (s->relay_role != RELAY_INNER || !relay_live(s) || len > sizeof buf - 12) return 0;
    memcpy(buf, s->relay_route, 12);
    memcpy(buf + 12, pkt, len);
    return !vlink_conn_queue_msg(s->relay_other->conn, VLINK_MSG_RELAY_PACKET, buf, len + 12);
}

static void relay_receive(vlink_session *s, const uint8_t *buf, size_t len) {
    vlink_packet p;
    if ((s->relay_role != RELAY_BRIDGE && s->relay_role != RELAY_LEG && s->relay_role != RELAY_WAIT) ||
        len <= 12 || len > 2060 || memcmp(buf, s->relay_route, 12) || !relay_live(s) ||
        vpacket_parse(buf + 12, len - 12, 0, &p)) return;
    int initial = p.kind == VLINK_PKT_INITIAL && p.mode == 1 && p.scid && p.dcid;
    if (!initial && (p.kind != VLINK_PKT_SHORT || !p.has_path || p.path_id != VLINK_PATH_RELAY_ID ||
                     p.payload_len < 16)) return;
    uint64_t now = node_now(s->node);
    if (s->relay_role == RELAY_WAIT && (!initial || now >= s->relay_until ||
        !relay_new(s, VLINK_ROLE_ACCEPTOR, p.dcid, p.scid))) return;
    vlink_session *dst = s->relay_other;
    if (s->relay_role == RELAY_BRIDGE) {
        (void)vlink_conn_queue_msg(dst->conn, VLINK_MSG_RELAY_PACKET, buf, len);
        return;
    }
    if (now >= dst->relay_until || p.dcid != vlink_conn_local_cid(dst->conn)) return;
    if (initial && (!dst->relay_only || vlink_conn_handshake_done(dst->conn) ||
                    p.scid != vlink_conn_peer_cid(dst->conn))) return;
    (void)vlink_conn_input(dst->conn, now, buf + 12, len - 12);
    if (initial) {
        const uint8_t *key = vlink_conn_candidate_key(dst->conn);
        if (key && (memcmp(key, dst->expect_pub, 32) || vlink_conn_commit_finish(dst->conn, session_send, dst, now)))
            vlink_conn_close(dst->conn, 0x0b, "not-accepted");
        if (vlink_conn_handshake_done(dst->conn)) {
            key = vlink_conn_peer_static(dst->conn);
            if (!key || memcmp(key, dst->expect_pub, 32)) vlink_conn_close(dst->conn, 0x0b, "not-accepted");
        }
        return;
    }
    if (!vlink_conn_last_rx_ok(dst->conn)) return;
    int idx = vlink_conn_last_rx_path(dst->conn);
    if ((unsigned)idx < 4) dst->received_packets[idx]++;
    /* One-way traffic is insufficient: renew only on our own round trip. */
    if (now && vlink_conn_path_reply_ms(dst->conn, idx) == now) {
        dst->relay_confirmed = 1;
        dst->relay_until = now + 3500;
    }
}

vlink_result vlink_coord_offer(vlink_session *recipient, const char *recipient_id,
                               vlink_session *source, const char *source_id,
                               const uint8_t tx[12], uint32_t max_age_ms) {
    uint8_t to[32], from[32];
    if (!recipient || !source || source->node != recipient->node || !tx || !max_age_ms ||
        max_age_ms > 60000 || vlink_identity_parse_id(recipient_id, to) ||
        vlink_identity_parse_id(source_id, from) || !memcmp(to, from, 32)) return VLINK_E_INVALID_ARGUMENT;
    vlink_result rc = coord_check(recipient, to);
    if (!rc) rc = coord_check(source, from);
    if (rc) return rc;
    if (source->tcp_only) return VLINK_E_UNSUPPORTED;
    uint64_t now = node_now(source->node);
    if (!source->observed_udp || !vlink_conn_path_validated(source->conn, 0) ||
        now < source->observed_udp_ms || now - source->observed_udp_ms > max_age_ms)
        return VLINK_E_WOULD_BLOCK;
    vlink_endpoint ep;
    vl_endpoint addr;
    if (!ep_export(&source->peer, &ep) || ep.scope_id || !ep.port ||
        !ep_import(&addr, &ep) || !race_unicast(&addr)) return VLINK_E_UNSUPPORTED;
    uint8_t packet[64] = {1};
    memcpy(packet + 1, tx, 12);
    memcpy(packet + 13, from, 32);
    packet[45] = ep.family;
    put16(packet + 46, ep.port);
    size_t bytes = ep.family == VLINK_IPV4 ? 4 : 16;
    memcpy(packet + 48, ep.address, bytes);
    return vlink_session_send_message_ex(recipient, VLINK_MSG_COORD_OFFER, packet, 48 + bytes);
}

vlink_result vlink_node_rv_register(vlink_node *node, const vlink_endpoint *server, uint16_t ttl_s) {
    if (!ttl_s || ttl_s > RV_TTL_MAX) return VLINK_E_INVALID_ARGUMENT;
    vl_endpoint dst;
    vlink_result rc = query_server(node, server, &dst);
    if (rc) return rc;
    uint8_t packet[5 + VLINK_RV_ID + 2];
    put32(packet, RV_DUAL);
    packet[4] = RV_REGISTER;
    memcpy(packet + 5, vlink_identity_pub(node->identity), VLINK_RV_ID);
    put16(packet + 5 + VLINK_RV_ID, ttl_s);
    ssize_t sent = sendto(node->fd, packet, sizeof packet, 0, &dst.sa, ep_len(&dst));
    return sent == (ssize_t)sizeof packet ? VLINK_OK : VLINK_E_IO;
}

vlink_result vlink_node_rv_lookup(vlink_node *node, const vlink_endpoint *server,
                                  const char *device_id, uint32_t timeout_ms) {
    uint8_t id[VLINK_RV_ID];
    if (!node || !device_id || vlink_identity_parse_id(device_id, id)) return VLINK_E_INVALID_ARGUMENT;
    if (!node->secure || !node->identity) return VLINK_E_UNSUPPORTED;
    if (!vlink_identity_has_peer(node->identity, id)) return VLINK_E_NOT_PAIRED;
    struct udp_query *q = &node->rv;
    vlink_result rc = query_init(node, q, server, timeout_ms);
    if (rc) return rc;
    put32(q->request, RV_DUAL);
    q->request[4] = RV_LOOKUP_TX;
    memcpy(q->request + 5, id, VLINK_RV_ID);
    node_random(node, q->request + 5 + VLINK_RV_ID, RV_TX_SIZE);
    q->len = 5 + VLINK_RV_ID + RV_TX_SIZE;
    query_tick(node, q, q->wake);
    return q->status == VLINK_E_WOULD_BLOCK ? VLINK_OK : q->status;
}

static int rv_receive(vlink_node *node, const vl_endpoint *from, const uint8_t *buf, size_t len) {
    if (len < 5 || get32(buf) != RV_DUAL) return 0;
    struct udp_query *q = &node->rv;
    if (buf[4] != RV_RESULT_TX || q->status != VLINK_E_WOULD_BLOCK || !same_peer(&q->server, from) ||
        node_now(node) >= q->deadline || len <= q->len || memcmp(buf + 5, q->request + 5, q->len - 5)) return 1;
    vlink_endpoint ep;
    vl_endpoint addr;
    if (!rv_read_endpoint(buf + q->len, len - q->len, &ep)) return 1;
    if (!ep.family) q->status = VLINK_E_NOT_FOUND;
    else if (ep_import(&addr, &ep) && race_unicast(&addr)) {
        q->mapped = ep;
        q->status = VLINK_OK;
    }
    return 1;
}

vlink_result vlink_node_rv_take(vlink_node *node, vlink_endpoint *candidate) {
    return node ? query_take(node, &node->rv, candidate, VLINK_E_CLOSED) : VLINK_E_INVALID_ARGUMENT;
}

void vlink_node_rv_cancel(vlink_node *node) {
    if (node) memset(&node->rv, 0, sizeof node->rv);
}
#endif

/* ---- compare-code pairing (docs/03 §6) ---- */

static void sas_send(vlink_session *s, uint8_t type, const uint8_t *payload, size_t len) {
    uint8_t msg[96];
    if (len + 1 > sizeof msg) return;
    msg[0] = type;
    if (len) memcpy(msg + 1, payload, len);
    (void)vlink_conn_queue(s->conn, msg, len + 1);
}

static void sas_show_code(vlink_session *s) {
    vlink_sas_fn cb;
    if (s->sas_code_shown) return;
    vlink_sas_code(s->sas_h, s->sas_ni, s->sas_nr, s->sas_code);
    s->sas_code_shown = 1;
    cb = s->sas_cb ? s->sas_cb : s->node->sas_cb;
    if (cb) cb(s->sas_ctx ? s->sas_ctx : s->node->sas_ctx, s, s->sas_code);
}

static void sas_finish(vlink_session *s) {
    const uint8_t *peer_pub;
    if (!s->sas_sent_confirm || !s->sas_got_confirm) return;
    peer_pub = vlink_conn_peer_static(s->conn);
    if (peer_pub && s->node->identity) {
        char name[64];
        snprintf(name, sizeof name, "peer-%02x%02x", peer_pub[0], peer_pub[1]);
        if (vlink_identity_add_peer(s->node->identity, peer_pub, name, "sas", node_now(s->node))) {
            vlink_conn_close(s->conn, 0x0b, "identity-write");
            return;
        }
        s->paired_done = 1;
    }
    s->sas_active = 0;
}

static void sas_handle(vlink_session *s, const uint8_t *msg, size_t len) {
    uint8_t type = msg[0];
    const uint8_t *p = msg + 1;
    size_t plen = len - 1;

    switch (type) {
    case 0x30: /* responder's commitment (initiator only) */
        if (s->sas_role != 0 || plen != 64) return;
        memcpy(s->sas_commit, p, 64);
        node_random(s->node, s->sas_ni, 32);
        sas_send(s, 0x31, s->sas_ni, 32);
        break;
    case 0x31: /* initiator's nonce (responder only) */
        if (s->sas_role != 1 || plen != 32) return;
        memcpy(s->sas_ni, p, 32);
        sas_send(s, 0x32, s->sas_nr, 32);
        sas_show_code(s);
        break;
    case 0x32: /* the responder reveals its nonce (initiator only) */
        if (s->sas_role != 0 || plen != 32) return;
        if (!vlink_sas_verify(s->sas_h, p, s->sas_commit)) {
            vlink_conn_close(s->conn, 0x06, "sas-mismatch");
            return;
        }
        memcpy(s->sas_nr, p, 32);
        sas_show_code(s);
        break;
    case 0x33: /* confirm / reject */
        if (plen != 1) return;
        if (p[0] == 0) {
            vlink_conn_close(s->conn, 0x06, "rejected");
            return;
        }
        s->sas_got_confirm = 1;
        sas_finish(s);
        break;
    default:
        break;
    }
}

static void sas_pump(vlink_session *s) {
    uint8_t more[128];
    size_t n;

    if (!s->sas_active) return;
    n = vlink_conn_read(s->conn, more, sizeof more);
    if (n > 0) {
        if (s->sas_rx_len + n > sizeof s->sas_rx) {
            vlink_conn_close(s->conn, 0x04, "bad-sas");
            return;
        }
        memcpy(s->sas_rx + s->sas_rx_len, more, n);
        s->sas_rx_len += n;
    }

    while (s->sas_active && s->sas_rx_len > 0) {
        size_t need;
        switch (s->sas_rx[0]) {
        case 0x30:
            need = 1 + 64;
            break;
        case 0x31:
        case 0x32:
            need = 1 + 32;
            break;
        case 0x33:
            need = 1 + 1;
            break;
        default:
            vlink_conn_close(s->conn, 0x04, "bad-sas");
            return;
        }
        if (s->sas_rx_len < need) break;
        sas_handle(s, s->sas_rx, need);
        memmove(s->sas_rx, s->sas_rx + need, s->sas_rx_len - need);
        s->sas_rx_len -= need;
    }
}

static void sas_start(vlink_session *s) {
    s->sas_active = 1;
    s->sas_role = s->role == VLINK_ROLE_DIALER ? 0 : 1;
    vlink_conn_handshake_hash(s->conn, s->sas_h);
    if (s->sas_role == 1) {
        node_random(s->node, s->sas_nr, 32);
        vlink_sas_commit(s->sas_h, s->sas_nr, s->sas_commit);
        sas_send(s, 0x30, s->sas_commit, 64);
    }
}

static void fd_nosigpipe(int fd) {
#if defined(SO_NOSIGPIPE)
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#else
    (void)fd;
#endif
}

static int tcp_connected(const struct pollfd *pfd);

/* vl_sock_write() that never raises SIGPIPE (Linux has no SO_NOSIGPIPE). */
#ifndef VLINK_OMIT_FORWARD
static ssize_t fwd_write(int fd, const void *buf, size_t len) {
#if defined(MSG_NOSIGNAL)
    return send(fd, buf, len, MSG_NOSIGNAL);
#else
    return vl_sock_write(fd, buf, len);
#endif
}

static struct fwd_service *find_service(vlink_node *n, const char *name) {
    int i;
    for (i = 0; i < MAX_FWD_SERVICES; i++) {
        if (n->services[i].used && strcmp(n->services[i].name, name) == 0) return &n->services[i];
    }
    return NULL;
}

static void fwd_conn_close_ex(struct fwd_conn *fc, int send_fin) {
    if (!fc || !fc->used) return;
    if (fc->fd >= 0) vl_sock_close(fc->fd);
    fc->used = 0; /* release the stream slot only after detaching this bridge */
    if (fc->stream && send_fin) (void)vlink_stream_close(fc->stream);
    memset(fc, 0, sizeof *fc);
}

static void fwd_conn_close(struct fwd_conn *fc) { fwd_conn_close_ex(fc, 1); }

void vl_forward_unlink(vlink_node *node, vlink_link *link) {
    for (int i = 0; i < MAX_FWD_LISTENS; i++) {
        struct fwd_listen *l = &node->listens[i];
        if (!l->used || l->link != link) continue;
        vl_sock_close(l->fd);
        *l = (struct fwd_listen){0};
    }
    for (int i = 0; i < MAX_FWD_CONNS; i++) {
        struct fwd_conn *fc = &node->conns[i];
        if (fc->used && fc->link == link) fwd_conn_close(fc);
    }
}

static int fwd_admitted(const struct fwd_service *svc, const vlink_session *s) {
    const uint8_t *pub = vlink_conn_peer_static(s->conn);
    return s->last_state == VLINK_OPEN && !s->sas_active && !s->private_attempt &&
           vlink_conn_state(s->conn) == VLINK_CONN_OPEN && pub && s->node->identity &&
           vlink_identity_has_peer(s->node->identity, pub) &&
           (svc->allow_any || (svc->has_allow && !memcmp(pub, svc->allow_pub, 32)));
}

static int fwd_nonblock(int fd) {
    return vl_sock_set_nonblock(fd) == 0;
}

/* Keep the result pending under control-stream backpressure. A negative fd
 * means the target has already been closed and only rejection is pending. */
static void fwd_reject(struct fwd_conn *fc) {
    vlink_stream *st = fc->stream;
    if (fc->fd >= 0) vl_sock_close(fc->fd);
    fc->fd = -1;
    fc->connected = 0; /* never revive a queued rejection after reauthorization */
    st->rx_len = 0;
    uint8_t result[10];
    size_t hlen = chan_encode_id(result, sizeof result - 1, st->channel);
    if (!hlen) return;
    result[hlen] = 0;
    if (vlink_session_send_message_ex(st->session, VLINK_MSG_CHAN_RESULT, result, hlen + 1) == VLINK_E_WOULD_BLOCK)
        return;
    fwd_conn_close_ex(fc, 0);
    st->rejected = 1;
    st->sent_fin = st->eof = 1;
    chan_maybe_release(st);
}

static void fwd_enforce(vlink_node *node) {
    for (int i = 0; i < MAX_FWD_CONNS; i++) {
        struct fwd_conn *fc = &node->conns[i];
        if (!fc->used || !fc->service || fwd_admitted(fc->service, fc->stream->session)) continue;
        if (!fc->stream->open) {
            fwd_reject(fc);
            continue;
        }
        /* Stop both directions, including unread local buffers. */
        fc->stream->rx_len = 0;
        fc->stream->discard = 1;
        fc->stream->eof = 1;
        fwd_conn_close(fc);
    }
}

static int fwd_conn_setup(vlink_node *node, struct fwd_conn *fc, struct fwd_service *svc,
                          vlink_stream *stream) {
    int fd;
    fd = socket(svc->target.sa.sa_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fd_nosigpipe(fd);
    if (!fwd_nonblock(fd) || (connect(fd, &svc->target.sa, ep_len(&svc->target)) && errno != EINPROGRESS)) {
        vl_sock_close(fd);
        return -1;
    }
    memset(fc, 0, sizeof *fc);
    fc->connect_until = node_now(node) + 10000;
    fc->used = 1;
    fc->fd = fd;
    fc->stream = stream;
    fc->service = svc;
    return 0;
}

static void fwd_pump(vlink_node *node) {
    int i;
    fwd_enforce(node);
    for (i = 0; i < MAX_FWD_CONNS; i++) {
        struct fwd_conn *fc = &node->conns[i];
        uint8_t buf[FWD_BUF];
        if (!fc->used) continue;

        if (fc->stream->rejected || vlink_session_get_state(fc->stream->session) == VLINK_CLOSED) {
            fwd_conn_close(fc);
            continue;
        }
        if (!fc->connected) {
            struct pollfd pfd = {fc->fd, POLLOUT, 0};
            if (fc->fd < 0 || node_now(node) >= fc->connect_until) {
                fwd_reject(fc);
                continue;
            }
            int ready = poll(&pfd, 1, 0);
            if (!ready || (ready < 0 && errno == EINTR)) continue;
            if (ready < 0 || !tcp_connected(&pfd)) {
                fwd_reject(fc);
                continue;
            }
            fc->connected = 1;
        }
        if (fc->service && !fc->stream->open) {
            uint8_t result[10];
            size_t hlen = chan_encode_id(result, sizeof result - 1, fc->stream->channel);
            if (!hlen) continue;
            result[hlen] = 1;
            if (vlink_session_send_message_ex(fc->stream->session, VLINK_MSG_CHAN_RESULT, result, hlen + 1)) continue;
            fc->stream->open = 1;
        }

        /* stream -> TCP; do not read while the TCP side is backed up. Drain a
         * few chunks per poll: one read per poll caps a bridge at buf/poll. */
        {
        int rounds;
        for (rounds = 0; rounds < 8 && !fc->eof_out && fc->out_len == 0; rounds++) {
            size_t n = vlink_stream_read(fc->stream, buf, sizeof buf);
            if (n == 0 && vlink_stream_eof(fc->stream)) {
                /* The peer finished sending. Our own direction may still have
                 * bytes to deliver (half-close), so only shut the local write
                 * side; the FIN goes out when the local TCP EOFs. */
                fc->eof_out = 1;
                shutdown(fc->fd, SHUT_WR);
            }
            if (n) {
                size_t off = 0;
                while (off < n) {
                    ssize_t w = fwd_write(fc->fd, buf + off, n - off);
                    if (w > 0) {
                        off += (size_t)w;
                    } else if (w < 0 && errno == EINTR) {
                        continue;
                    } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        /* Keep the rest for the next poll. */
                        size_t rem = n - off;
                        if (fc->out_len == 0 && rem <= sizeof fc->out) {
                            memcpy(fc->out, buf + off, rem);
                            fc->out_len = rem;
                            fc->out_off = 0;
                        }
                        break;
                    } else {
                        fc->eof_out = 1;
                        break;
                    }
                }
            }
            if (fc->eof_out && fc->connected) shutdown(fc->fd, SHUT_WR);
            if (n == 0) break;
        }
        }
        if (!fc->used) continue;

        /* pending TCP writes */
        while (fc->out_len > 0) {
            ssize_t w = fwd_write(fc->fd, fc->out + fc->out_off, fc->out_len);
            if (w > 0) {
                fc->out_off += (size_t)w;
                fc->out_len -= (size_t)w;
                if (fc->out_len == 0) fc->out_off = 0;
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                /* Fatal write error (EPIPE/ECONNRESET): clear pending buffer to prevent POLLOUT spin. */
                fc->out_len = 0;
                fc->out_off = 0;
                fc->eof_out = 1;
                break;
            }
        }

        /* TCP -> stream: keep bytes when the stream window is closed. */
        if (fc->in_len > 0) {
            const char *err = vlink_stream_write(fc->stream, fc->in, fc->in_len);
            if (err == NULL) {
                fc->in_len = 0;
            } else if (strcmp(err, "busy") != 0) {
                fwd_conn_close(fc);
                continue;
            }
        }
        {
        int rounds;
        for (rounds = 0; rounds < 8 && !fc->eof_in && fc->in_len == 0; rounds++) {
            /* Bound the work done by one bridge per poll. */
            ssize_t r = vl_sock_read(fc->fd, fc->in, CHAN_CHUNK);
            if (r > 0) {
                const char *e = vlink_stream_write(fc->stream, fc->in, (size_t)r);
                if (e == NULL) {
                    fc->in_len = 0;
                } else if (strcmp(e, "busy") == 0) {
                    fc->in_len = (size_t)r;
                } else {
                    fwd_conn_close(fc);
                    break;
                }
                continue;
            } else if (r == 0) {
                fc->eof_in = 1;
                (void)vlink_stream_close(fc->stream);
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                fwd_conn_close(fc);
            }
            break;
        }
        }
        if (fc->used && fc->eof_in && fc->eof_out) fwd_conn_close(fc);
    }
}
#endif

static void session_release(vlink_node *n, vlink_session *s) {
    int i;
    if (!s) return;
    if (s->owner) s->owner->invalidate(s->owner->ctx, VLINK_E_CLOSED);
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    vlink_relay_stop(s);
#endif
    retry_cancel(s);
    if (s->carrier != NULL) tcp_drop(s, "release");
#ifndef VLINK_OMIT_FORWARD
    /* Anything bridging this session must go first: a stale stream pointer
     * would be used after free (M4 review P0). */
    if (n) {
        for (i = 0; i < MAX_FWD_CONNS; i++) {
            if (n->conns[i].used && n->conns[i].stream && n->conns[i].stream->session == s)
                fwd_conn_close(&n->conns[i]);
        }
        for (i = 0; i < MAX_FWD_LISTENS; i++) {
            if (n->listens[i].used && n->listens[i].session == s) {
                vl_sock_close(n->listens[i].fd);
                memset(&n->listens[i], 0, sizeof n->listens[i]);
            }
        }
    }
#else
    (void)n;
#endif
    /* Carrier and forwarding teardown above still need the connection. */
#ifndef VLINK_OMIT_TASKS
    transfer_shutdown(&s->transfers);
#endif
    vlink_conn_free(s->conn);
    free(s->frames.data);
    free(s->tcp_out);
    for (i = 0; i < MAX_CHANS; i++) free(s->chans[i].rx);
    for (i = 0; i < 16; i++) free(s->appq[i].data);
    free(s);
}

void vlink_node_set_event_handler(vlink_node *node, vlink_event_fn handler, void *ctx) {
    if (!node) return;
    node->handler = handler;
    node->handler_ctx = ctx;
    for (int i = 0; i < node->nsessions; i++) {
        vlink_session *s = node->sessions[i];
        s->event_open = s->event_paired = s->event_readable = 0;
    }
}

static void emit_event(vlink_session *s, vlink_event_type type, const char *reason) {
    vlink_node *node = s->node;
    if (!node->handler || s->private_attempt) return;
    vlink_event ev = {sizeof ev, type, s, vlink_result_from_reason(reason), reason,
                      vlink_conn_path_id(s->conn, vlink_conn_path_active(s->conn)),
                      s->role == VLINK_ROLE_ACCEPTOR};
    node->handler(node->handler_ctx, &ev);
}

static void notify_open_events(vlink_session *s) {
    if (s->private_attempt || !s->node->handler || s->sas_active || vlink_session_get_state(s) != VLINK_OPEN) return;
    uint32_t path = vlink_conn_path_id(s->conn, vlink_conn_path_active(s->conn));
    if (!s->event_open) {
        s->event_open = 1;
        s->event_path = path;
        emit_event(s, VLINK_EVENT_CONNECTED, NULL);
    } else if (s->event_path != path) {
        s->event_path = path;
        emit_event(s, VLINK_EVENT_PATH_CHANGED, NULL);
    }
    /* A callback may close the session or replace the handler. */
    if (!s->event_open || vlink_session_get_state(s) != VLINK_OPEN) return;
    if (s->paired_done && !s->event_paired) {
        s->event_paired = 1;
        emit_event(s, VLINK_EVENT_PAIRED, NULL);
    }
    if (!s->dedicated && s->event_open && vlink_session_get_state(s) == VLINK_OPEN &&
        s->appq_len && !s->event_readable) {
        s->event_readable = 1;
        emit_event(s, VLINK_EVENT_MESSAGE, NULL);
    }
}

static void notify_states(vlink_node *node) {
    int i;
    for (i = 0; i < node->nsessions; i++) {
        vlink_session *s = node->sessions[i];
        int st = vlink_conn_state(s->conn);

        if (st == VLINK_CONN_CONNECTING) continue;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
        if (st == VLINK_CONN_OPEN && s->relay_only && !s->relay_confirmed) continue;
#endif
        if (st == VLINK_CONN_OPEN && s->last_state != VLINK_OPEN) {
            if (!s->opened) {
                const uint8_t *peer_pub = vlink_conn_peer_static(s->conn);
                uint8_t mode = vlink_conn_mode(s->conn);
                s->opened = 1;

                /* Identity is checked before the connection is reported open:
                 * a peer we have not paired with (or one whose key differs
                 * from the scanned code) must never look connected. The
                 * plaintext simulation engine has no identity to check. */
                if (node->secure) {
                    /* A key mismatch with the scanned code is fatal. */
                    if (s->have_expect &&
                        (!peer_pub || memcmp(peer_pub, s->expect_pub, 32) != 0)) {
                        vlink_conn_close(s->conn, 0x0b, "not-accepted");
                        continue;
                    }
                    if (mode == 0x01) {
                        if (!peer_pub || !node->identity ||
                            !vlink_identity_has_peer(node->identity, peer_pub)) {
                            vlink_conn_close(s->conn, 0x0b, "not-paired");
                            continue;
                        }
                    } else if (mode == 0x02) {
                        if (s->pairing && peer_pub && node->identity) {
                            char name[64];
                            if (s->peer_name[0]) {
                                snprintf(name, sizeof name, "%s", s->peer_name);
                            } else {
                                snprintf(name, sizeof name, "peer-%02x%02x", peer_pub[0],
                                         peer_pub[1]);
                            }
                            if (vlink_identity_add_peer(node->identity, peer_pub, name, "qr",
                                                        node_now(node))) {
                                vlink_conn_close(s->conn, 0x0b, "identity-write");
                                continue;
                            }
                            s->paired_done = 1;
                            if (s->role == VLINK_ROLE_ACCEPTOR) node->pending_valid = 0;
                        }
                    } else if (mode == 0x03) {
                        sas_start(s);
                    } else {
                        /* Group-token mode (0x04) is not implemented yet. */
                        vlink_conn_close(s->conn, 0x0b, "not-supported");
                        continue;
                    }
                }
            }
            s->last_state = VLINK_OPEN;
            if (s->role == VLINK_ROLE_ACCEPTOR && s->private_attempt) {
                /* Paired reconnects are private until message 3 and admission.
                 * Losing attempts never reach application code. */
                if (!node->accept) {
                    vlink_session_close(s);
                    continue;
                }
                s->private_attempt = 0;
                node->accept(node->accept_ctx, s);
                if (vlink_session_get_state(s) != VLINK_OPEN) continue;
                if (s->framed) s->drain_pending = 1;
            }
            if (s->dial_deadline) {
                s->dial_deadline = s->fallback_at = 0;
                if (s->dial_tcp_port && !s->tcp_only && !getenv("VLINK_DISABLE_MULTICARRIER")) {
                    if (node->activity) s->automatic_tcp = s->maintain_tcp = 1;
                    s->retry_port = s->dial_tcp_port;
                    s->retry_at = node_now(node);
                    if (!s->retry_at) s->retry_at = 1;
                }
            }
            if (node->activity && !s->private_attempt) {
                vl_conn_network(s->conn, node->network, node_now(node));
                (void)vl_conn_activity(s->conn, node->activity, node_now(node));
            }
            if (s->callback) s->callback(s->ctx, s, VLINK_OPEN, NULL);
        } else if (st == VLINK_CONN_CLOSED && !s->notified_closed) {
            const char *why = vlink_conn_close_reason(s->conn);
            retry_cancel(s);
            s->dial_deadline = s->fallback_at = 0;
            s->dial_connecting = s->probe_pending = 0;
            s->notified_closed = 1;
            s->last_state = VLINK_CLOSED;
            if (s->callback) s->callback(s->ctx, s, VLINK_CLOSED, why[0] ? why : "closed");
            emit_event(s, VLINK_EVENT_DISCONNECTED, why[0] ? why : "closed");
            /* The callback may dial another session and still inspect s. */
            s->dead = 1;
        }
        if (st == VLINK_CONN_OPEN) notify_open_events(s);
    }
}



/* Probe/echo exchange (docs/03 §1.1). Both datagrams are 20 bytes and look
 * identical; we treat one as an echo when we are waiting for it from that
 * address, otherwise as a peer's probe and answer it. */
/* Only a well-formed v3 probe may be echoed, and at most once per 100 ms per
 * source: otherwise two nodes would reflect each other's probes forever and
 * the node becomes an amplifier. */
static int probe_is_valid(const uint8_t *pkt) {
    int i;
    if (memcmp(pkt, "PLV2", 4) != 0) return 0;
    for (i = 4; i < 12; i++) {
        if (pkt[i] != 0) return 0;
    }
    if (pkt[12] != 0xff || pkt[13] != 0xff || pkt[14] != 0xff || pkt[15] != 0xff) return 0;
    return pkt[16] == 0 && pkt[17] == 0 && pkt[18] == 0 && pkt[19] == 3;
}

static void handle_probe(vlink_node *node, const uint8_t *pkt, const vl_endpoint *from) {
    /* Each listener has its own source history and potentially its own clock. */
    struct probe_record *recent = node->recent_probes;
    uint64_t now;
    int i;

    if (!probe_is_valid(pkt)) return;

    for (i = 0; i < node->nsessions; i++) {
        vlink_session *s = node->sessions[i];
        if (s->probe_pending && same_peer(&s->peer, from)) {
            s->probe_pending = 0;
            vlink_conn_begin_handshake(s->conn);
            return;
        }
    }

    now = node_now(node);
    {
        int slot = 0;
        for (i = 0; i < 8; i++) {
            if (recent[i].used && same_peer(&recent[i].addr, from)) {
                if (now - recent[i].at < 100) return; /* too soon */
                recent[i].at = now;
                (void)sendto(node->fd, pkt, PROBE_LEN, 0, (const struct sockaddr *)from,
                             ep_len(from));
                return;
            }
            if (!recent[i].used) {
                slot = i;
                break;
            }
        }
        recent[slot].addr = *from;
        recent[slot].at = now;
        recent[slot].used = 1;
    }
    (void)sendto(node->fd, pkt, PROBE_LEN, 0, (const struct sockaddr *)from, ep_len(from));
}

static void handle_datagram(vlink_node *node, const uint8_t *pkt, size_t len,
                            const vl_endpoint *from, struct tcp_conn *tc) {
    vlink_packet p;
    vlink_session *s;
    int created = 0; /* this datagram/frame created the session */

    if (len == PROBE_LEN && memcmp(pkt, "PLV2", 4) == 0) {
        if (!tc && !node->draining) handle_probe(node, pkt, from);
        return;
    }
    if (vpacket_parse(pkt, len, 0, &p) != 0) {
        tcp_note("parse-fail", "datagram", -1, (int)len);
        return;
    }

    if (p.has_path && p.path_id == VLINK_PATH_RELAY_ID) return;
    s = find_by_local_cid(node, p.dcid);
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (s && s->relay_only && (tc || !s->direct_until || node_now(node) >= s->direct_until ||
        p.kind != VLINK_PKT_SHORT || (p.has_path && p.path_id) || !same_peer(&s->paths[0].addr, from) ||
        !relay_live(s))) return;
#endif
    if (tc && tc->bound && tc->bound != s) return;
    if (!s) {
        if (!node->accept || node->draining || p.kind != VLINK_PKT_INITIAL || p.scid == 0) {
            return;
        }
        /* Anti-DoS isolation: cap unauthenticated inbound UDP ACCEPTOR sessions at 16.
         * True FIFO eviction via monotonic `created_seq` (never touches outbound dialers),
         * immediately marking unexposed private attempts dead for same-tick in-place slot reuse. */
        if (!tc) {
            int unauth_udp = 0;
            vlink_session *oldest = NULL;
            for (int i = 0; i < node->nsessions; ++i) {
                vlink_session *x = node->sessions[i];
                if (x && !x->dead && x->role == VLINK_ROLE_ACCEPTOR && !x->tcp_only &&
                    !x->dial_deadline && x->conn &&
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
                    !x->relay_only &&
#endif
                    vlink_session_get_state(x) == VLINK_CONNECTING) {
                    if (!oldest || x->created_seq < oldest->created_seq) oldest = x;
                    unauth_udp++;
                }
            }
            if (unauth_udp >= 16) {
                if (oldest && oldest->private_attempt && !oldest->pins && !oldest->callback) {
                    vlink_session_close(oldest);
                    oldest->notified_closed = 1;
                    oldest->dead = 1;
                } else {
                    return; /* All 16 slots are app-pinned; drop flood packet without exceeding cap */
                }
            }
        }
        created = 1;
        {
            const uint8_t *use_psk = node->psk;
            uint8_t mode = p.mode ? p.mode : 0x01;
            if (node->secure && p.mode == 0x02) {
                /* QR mode: the psk is the one-time secret this node showed. */
                if (!node->pending_valid || node_now(node) > node->pending_expires) {
                    /* The one-time secret is consumed by the first pairing and
                     * expires: a client still holding the old text gets no
                     * session. Say so instead of dropping the packet. */
                    tcp_note("pair-reject", node->pending_valid ? "secret-expired"
                                                                : "secret-consumed",
                             -1, 0);
                    node->pending_valid = 0;
                    memset(node->pending_secret, 0, sizeof node->pending_secret);
                    return;
                }
                use_psk = node->pending_secret;
                mode = 0x02;
            }
            s = session_new(node, VLINK_ROLE_ACCEPTOR, p.dcid, p.scid, from, use_psk, mode, NULL);
        }
        if (!s) return;
        s->callback = NULL;
        if (node->secure && vlink_conn_mode(s->conn) == 0x01) s->private_attempt = 1;
        else if (node->accept) node->accept(node->accept_ctx, s);
    }
    if (tc && carrier_live(tc) && created) {
        /* Brand-new session created on this TCP carrier: bind before input so
         * the handshake reply goes back over the same stream. */
        tc->bound = s;
        if (tcp_bind_session(s, tc, 1, 0)) {
            tcp_conn_close(node, tc);
            return;
        }
        s->probe_pending = 0;
    }
    (void)vlink_conn_input(s->conn, node_now(node), pkt, len);
    /* For an existing session, bind a new TCP carrier ONLY after the packet
     * passes AEAD authentication: an unauthenticated peer that guesses a DCID
     * must never hijack or reset the session's active TCP stream. */
    if (tc && carrier_live(tc) && !created && vlink_conn_last_rx_ok(s->conn)) {
        if (s->carrier != tc) {
            if (s->carrier) carrier_release(s->carrier);
            tc->bound = s;
            if (tcp_bind_session(s, tc, 0, 0)) {
                tcp_conn_close(node, tc);
                return;
            }
        }
        s->probe_pending = 0;
    }
    /* Authenticated packets can move the path's address: NAT rebinding must
     * not leave us sending to a dead mapping (docs/03 §5.3). */
    if (vlink_conn_last_rx_ok(s->conn)) {
        int pi = tc ? s->tcp_path_idx : vlink_conn_last_rx_path(s->conn);
        if ((unsigned)pi < 4) s->received_packets[pi]++;
        if (tc || pi < 0) return;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
        if (s->relay_only) {
            if (pi || !vlink_conn_path_reply_ms(s->conn, 0)) return;
            s->direct_until = 0;
            s->relay_only = 0;
        }
#endif
        uint32_t id = vlink_conn_path_id(s->conn, pi);
        for (int i = 0; i < s->npaths; i++) {
            if (s->paths[i].id != id) continue;
            s->paths[i].addr = *from;
            if (!i) {
                s->peer = *from;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
                s->observed_udp = 1;
                s->observed_udp_ms = node_now(node);
#endif
            }
            break;
        }
    }
}

static struct tcp_conn *carrier_register(vlink_node *node, int fd, vlink_session *bound) {
    for (int i = 0; i < MAX_TCP_CONNS; i++) {
        struct tcp_conn *tc = &node->tcp[i];
        if (carrier_live(tc)) continue;
        tc->fd = fd;
        tc->rlen = 0;
        tc->bound = bound;
        tc->last_ms = node_now(node);
        tc->created_ms = tc->last_ms;
        return tc;
    }
    return NULL;
}

static void caps_send(vlink_session *s) {
    if (!s || s->caps_sent || vlink_conn_state(s->conn) != VLINK_CONN_OPEN) return;
    /* Encapsulate v2 capabilities inside VLINK_MSG_PROBE (0x31) with 6-byte magic "VLCAPS".
     * Legacy peers already silently discard all 0x31 frames (never entering appq!), guaranteeing
     * 100% zero-breakage interoperability with older vlinkd / directory / relay binaries. */
    uint8_t msg[16];
    uint32_t caps = VLINK_LOCAL_CAPS;
    uint32_t win = (s->node && s->node->low_memory) ? VL_MUX_INITIAL_WINDOW : VL_MUX_MAX_WINDOW;
    memcpy(msg, "VLCAPS", 6);
    msg[6] = (uint8_t)(VLINK_PROTO_VER >> 8);
    msg[7] = (uint8_t)(VLINK_PROTO_VER & 0xffu);
    msg[8]  = (uint8_t)(caps >> 24); msg[9]  = (uint8_t)(caps >> 16);
    msg[10] = (uint8_t)(caps >> 8);  msg[11] = (uint8_t)(caps & 0xffu);
    msg[12] = (uint8_t)(win >> 24);  msg[13] = (uint8_t)(win >> 16);
    msg[14] = (uint8_t)(win >> 8);   msg[15] = (uint8_t)(win & 0xffu);
    if (!vlink_conn_queue_msg(s->conn, VLINK_MSG_PROBE, msg, sizeof msg)) {
        s->caps_sent = 1;
    }
}

static void caps_handle(vlink_session *s, const uint8_t *buf, size_t len) {
    if (!s || s->caps_received || len < 10) return; /* Immutable once negotiated */
    uint16_t ver = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
    uint32_t pcaps = ((uint32_t)buf[2] << 24) | ((uint32_t)buf[3] << 16) |
                     ((uint32_t)buf[4] << 8)  | (uint32_t)buf[5];
    uint32_t pwin = ((uint32_t)buf[6] << 24) | ((uint32_t)buf[7] << 16) |
                    ((uint32_t)buf[8] << 8)  | (uint32_t)buf[9];
    s->caps_received = 1;
    s->peer_proto_ver = ver;
    s->peer_caps = pcaps;
    s->negotiated_caps = VLINK_LOCAL_CAPS & pcaps;
    if (s->negotiated_caps & VLINK_CAP_ABS_FLOW) {
        uint32_t max_sw = (s->node && s->node->low_memory) ? VL_MUX_INITIAL_WINDOW : VL_MUX_MAX_WINDOW;
        uint32_t max_cw = (s->node && s->node->low_memory) ? (256u << 10) : VLINK_MAX_CONN_WINDOW;
        uint32_t eff_win = pwin > max_sw ? max_sw : pwin;
        if (eff_win < VL_MUX_INITIAL_WINDOW) eff_win = VL_MUX_INITIAL_WINDOW;
        vlink_conn_set_flow_caps(s->conn, eff_win, max_cw);
    }
    if (!s->caps_sent) caps_send(s);
}

uint32_t vlink_session_negotiated_caps(const vlink_session *session) {
    return session ? session->negotiated_caps : 0u;
}

void vlink_node_stop_accepting(vlink_node *node) {
    if (!node) return;
    node->draining = 1;
    if (node->tcp_fd >= 0) {
        vl_sock_close(node->tcp_fd);
        node->tcp_fd = -1;
    }
}

vlink_result vlink_session_send_drain(vlink_session *session, uint16_t grace_seconds) {
    if (!session || !session->conn) return VLINK_E_INVALID_ARGUMENT;
    if (vlink_conn_state(session->conn) != VLINK_CONN_OPEN) return VLINK_E_CLOSED;
    /* Encapsulate inside VLINK_MSG_PROBE (0x31) with 7-byte magic "VLDRAIN" so legacy peers ignore cleanly. */
    uint8_t msg[10];
    memcpy(msg, "VLDRAIN", 7);
    msg[7] = (uint8_t)(grace_seconds >> 8);
    msg[8] = (uint8_t)(grace_seconds & 0xffu);
    msg[9] = 0;
    if (session->dial_deadline) return VLINK_E_WOULD_BLOCK;
    return vlink_result_from_reason(vlink_conn_queue_msg(session->conn, VLINK_MSG_PROBE, msg, sizeof msg));
}

uint32_t vlink_session_drain_generation(const vlink_session *session) {
    return session ? session->drain_generation : 0;
}

int vlink_session_peer_draining(const vlink_session *session) {
    return session ? session->peer_draining : 0;
}

uint16_t vlink_session_peer_drain_grace(const vlink_session *session) {
    return session ? session->peer_drain_grace_s : 0;
}

int vlink_session_uses_relay(const vlink_session *session, const vlink_session *via,
                             const uint8_t route[12]) {
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (!session || !via || !route) return 0;
    return session->relay_role == RELAY_INNER && session->relay_other == via &&
           memcmp(session->relay_route, route, 12) == 0;
#else
    (void)session; (void)via; (void)route;
    return 0;
#endif
}

static void tcp_accept_one(vlink_node *node) {
    for (;;) {
        int fd = vl_sock_accept(node->tcp_fd, NULL, NULL);
        if (fd < 0) return;
        /* Public TCP DoS isolation: cap unauthenticated/half-open carriers so
         * authenticated family peers always have dedicated connection slots. */
        int unauth = 0;
        for (int k = 0; k < MAX_TCP_CONNS; ++k) {
            if (node->tcp[k].fd < 0) continue;
            if (!node->tcp[k].bound ||
                vlink_conn_state(node->tcp[k].bound->conn) != VLINK_CONN_OPEN) {
                unauth++;
            }
        }
        if (unauth >= MAX_TCP_UNAUTH) {
            tcp_note("accept-close", "unauth-cap", fd, unauth);
            vl_sock_close(fd);
            continue;
        }
        fd_nosigpipe(fd);
        (void)vl_sock_set_nonblock(fd);
        {
            int one = 1;
            int snd = 4 << 20;
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof snd);
        }
        struct tcp_conn *tc = carrier_register(node, fd, NULL);
        if (!tc) {
            tcp_note("accept-close", "no-free-slot", fd, 0);
            vl_sock_close(fd);
            continue;
        }
        tcp_note("accept", "carrier", fd, (int)(tc - node->tcp));
    }
}

/* Read length-prefixed packets from one carrier and feed them to the normal
 * datagram path (same parse/handshake/ACL); replies go back on this stream. */
static void tcp_feed(vlink_node *node, struct tcp_conn *tc) {
    vl_endpoint from;
    socklen_t flen = sizeof from;
    int rounds = 0;
    memset(&from, 0, sizeof from);
    from.sa.sa_family = (sa_family_t)node->family;
    if (tc->fd >= 0) (void)getpeername(tc->fd, (struct sockaddr *)&from, &flen);
    while (carrier_live(tc) && rounds++ < 16) {
        size_t cap = sizeof tc->rbuf - tc->rlen;
        void *dst = tc->rbuf + tc->rlen;
        ssize_t n = tc->io.read ? carrier_result(tc->io.read(tc->io.ctx, dst, cap), cap)
                                : vl_sock_read(tc->fd, dst, cap);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            tcp_note("read-error", "feed", tc->fd, errno);
            if (tc->bound) tcp_drop(tc->bound, "feed-error");
            else carrier_release(tc);
            break;
        }
        if (n == 0) {
            tcp_note("read-eof", "feed", tc->fd, 0);
            if (tc->bound) tcp_drop(tc->bound, "feed-eof");
            else carrier_release(tc);
            break;
        }
        tc->rlen += (size_t)n;
        tc->last_ms = node_now(node);
        while (tc->rlen >= 4) {
            uint32_t fl = ((uint32_t)tc->rbuf[0] << 24) | ((uint32_t)tc->rbuf[1] << 16) |
                          ((uint32_t)tc->rbuf[2] << 8) | (uint32_t)tc->rbuf[3];
            if (fl == 0 || fl > 2048) {
                tcp_note("bad-frame", "feed", tc->fd, (int)fl);
                if (tc->bound) tcp_drop(tc->bound, "feed-bad");
                else carrier_release(tc);
                return;
            }
            if (tc->rlen < 4 + (size_t)fl) break;
            tcp_note("frame-in", "feed", tc->fd, (int)fl);
            handle_datagram(node, tc->rbuf + 4, fl, &from, tc);
            if (!carrier_live(tc)) return;
            memmove(tc->rbuf, tc->rbuf + 4 + fl, tc->rlen - 4 - fl);
            tc->rlen -= 4 + (size_t)fl;
        }
        if (tc->rlen == sizeof tc->rbuf) {
            tcp_note("buffer-full", "feed", tc->fd, 0);
            if (tc->bound) tcp_drop(tc->bound, "feed-full");
            else carrier_release(tc);
            return;
        }
    }
    if (carrier_live(tc) && tc->bound) tcp_flush_session(tc->bound);
}

static int tcp_start(const char *host, uint16_t port);
static const char *install_tcp(vlink_session *session, int fd, int primary);

static void dial_advance(vlink_session *s, uint64_t now) {
    if (!s->dial_deadline || vlink_session_get_state(s) != VLINK_CONNECTING) return;
    if (now >= s->dial_deadline) {
        retry_cancel(s);
        s->probe_pending = s->dial_connecting = 0;
        vlink_conn_close(s->conn, 0x07, "timeout");
        return;
    }
    if (!s->fallback_at || now < s->fallback_at) return;
    /* A UDP handshake might already have started. Use fresh connection IDs
     * and handshake state, but preserve the caller's handle and identity. */
    vlink_node *n = s->node;
    uint64_t local = node_rng(n), remote = node_rng(n);
    vlink_conn *next = vlink_conn_new_secure(VLINK_ROLE_DIALER, local, remote,
        n->cfg.mtu ? n->cfg.mtu : VLINK_MAX_PACKET, vlink_identity_secret(n->identity),
        s->psk, vlink_conn_mode(s->conn), vlink_identity_name(n->identity), node_rng_fn, n);
    s->fallback_at = 0;
    s->probe_pending = 0;
    if (!next) {
        vlink_conn_close(s->conn, 0x07, "no-memory");
        return;
    }
    vlink_conn_free(s->conn);
    s->conn = next;
    vlink_conn_set_flow_caps(s->conn, VL_MUX_INITIAL_WINDOW,
                             n->low_memory ? (256u << 10) : VLINK_INITIAL_MAX_DATA);
    if (n->low_memory) vlink_conn_set_mux_mem_cap(s->conn, 512u << 10);
    s->caps_sent = s->caps_received = 0;
    s->peer_proto_ver = 0;
    s->peer_caps = s->negotiated_caps = 0;
    s->tcp_only = s->dial_connecting = 1;
    s->retry_fd = tcp_start(s->retry_host, s->dial_tcp_port);
    if (s->retry_fd < 0) {
        s->dial_connecting = 0;
        vlink_conn_close(s->conn, 0x07, "connect-failed");
    }
}

int vlink_poll(vlink_node *node, int timeout_ms) {
    struct watch_set set;
    struct pollfd *pfds = set.fds;
    int *retry_at = set.retry, *tcp_at = set.tcp;
    int rc, i, nfd, udp_at = 0, lis_at;
    uint64_t now;

    if (!node || node->polling) return -1;
    node->polling = 1;
    now = node_now(node);
    for (i = 0; i < node->nsessions; i++) {
        vlink_session *s = node->sessions[i];
        dial_advance(s, now);
        if (!s || !s->retry_at) continue;
        if (s->carrier != NULL || vlink_session_get_state(s) != VLINK_OPEN ||
            getenv("VLINK_DISABLE_MULTICARRIER")) {
            retry_cancel(s);
            continue;
        }
        if (s->retry_fd < 0 && now >= s->retry_at && !standby_paused(s)) {
            s->retry_fd = tcp_start(s->retry_host, s->retry_port);
            if (s->retry_fd < 0) retry_schedule(s, now);
            else s->retry_at = now + 1000; /* connect deadline */
        }
    }
    nfd = collect_watches(node, &set);
    lis_at = set.listener;
    if (timeout_ms != 0) {
        int due = vlink_next_timeout_ms(node);
        if (due >= 0 && (timeout_ms < 0 || timeout_ms > due)) timeout_ms = due;
    }
    /* An external-only node cannot acquire a new fd while its owner blocks. */
    if (!nfd && timeout_ms < 0) timeout_ms = 0;
    rc = poll(pfds, (nfds_t)nfd, timeout_ms);
    if (rc < 0 && errno != EINTR) {
        node->polling = 0;
        return -1;
    }

    /* Finish dials before processing inputs that may recycle a session slot. */
    now = node_now(node);
    for (i = 0; i < node->nsessions; i++) {
        if (retry_at[i] < 0) continue;
        vlink_session *s = node->sessions[i];
        struct pollfd *p = &pfds[retry_at[i]];
        if (s->dial_connecting) {
            if (now >= s->dial_deadline) {
                dial_advance(s, now);
                continue;
            }
            if (rc <= 0 || !p->revents) continue;
            s->dial_connecting = 0;
            s->retry_fd = -1;
            if (!tcp_connected(p)) {
                vl_sock_close(p->fd);
                vlink_conn_close(s->conn, 0x07, "connect-failed");
            } else {
                const char *err = install_tcp(s, p->fd, 1);
                if (err) vlink_conn_close(s->conn, 0x07, err);
            }
            continue;
        }
        if ((rc <= 0 || !p->revents) && now < s->retry_at) continue;
        s->retry_fd = -1;
        if (rc <= 0 || !tcp_connected(p)) vl_sock_close(p->fd);
        else if (!install_tcp(s, p->fd, 0)) {
            tcp_note("retry", "attached", p->fd, 0);
            continue;
        }
        retry_schedule(s, now);
    }

    for (i = 0; i < node->nsessions; i++) dial_advance(node->sessions[i], now);
    if (node->fd >= 0 && rc > 0 && (pfds[udp_at].revents & POLLIN)) {
        int budget = 32;
        for (; budget > 0; budget--) {
            uint8_t buf[2049]; /* extra byte distinguishes oversized datagrams */
            vl_endpoint from = {0};
            socklen_t flen = sizeof from;
            ssize_t n = recvfrom(node->fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen);
            if (n < 0) break;
            if ((size_t)n == sizeof buf) continue;
#ifndef VLINK_OMIT_PUNCH
            if (punch_receive(node, &from, buf, (size_t)n)) continue;
#endif
#ifndef VLINK_OMIT_STUN
            if (stun_receive(node, &from, buf, (size_t)n)) continue;
#endif
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
            if (rv_receive(node, &from, buf, (size_t)n)) continue;
#endif
            handle_datagram(node, buf, (size_t)n, &from, NULL);
        }
    }
    if (rc > 0 && lis_at >= 0 && (pfds[lis_at].revents & POLLIN)) tcp_accept_one(node);
    for (i = 0; i < MAX_TCP_CONNS; i++) {
        if (node->tcp[i].io.read) {
            node->tcp[i].writes_left = 32;
            tcp_feed(node, &node->tcp[i]);
            continue;
        }
        if (tcp_at[i] < 0) continue;
        if ((pfds[tcp_at[i]].revents & POLLOUT) && node->tcp[i].bound)
            tcp_flush_session(node->tcp[i].bound);
        if (node->tcp[i].fd >= 0 && (pfds[tcp_at[i]].revents & POLLIN))
            tcp_feed(node, &node->tcp[i]);
        if (node->tcp[i].fd >= 0 &&
            (pfds[tcp_at[i]].revents & (POLLHUP | POLLERR | POLLNVAL)))
            tcp_feed(node, &node->tcp[i]);
    }

    now = node_now(node);
    vl_egress_peer udp[MAX_SESSIONS];
    unsigned nudp = 0;
    for (i = 0; i < node->nsessions; i++) {
        vlink_session *s = node->sessions[i];
        if (!s || s->dial_connecting) continue;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
        relay_tick(s, now);
#endif
        if (s->automatic_tcp && s->carrier && !s->tcp_verify_until &&
            vl_conn_replace_standby(s->conn, s->tcp_path_idx, now)) tcp_drop(s, "stale-standby");
        if (s->tcp_verify_until) {
            if (vlink_conn_path_validated(s->conn, s->tcp_path_idx)) s->tcp_verify_until = 0;
            else if (now >= s->tcp_verify_until) tcp_drop(s, "validation-timeout");
        }
        if (s->sas_active) sas_pump(s);
        if (!s->private_attempt && !s->sas_active && !s->dial_deadline && session_is_framed(node, s))
            session_dispatch_frames(s);
        if (s->probe_pending && now >= s->probe_at + 500) {
            uint8_t probe[PROBE_LEN];
            build_probe(probe);
            if (s->probe_tries >= 6 && !s->dial_deadline) {
                s->probe_pending = 0;
                vlink_conn_close(s->conn, 0x07, "timeout");
            } else {
                (void)sendto(node->fd, probe, PROBE_LEN, 0, (const struct sockaddr *)&s->peer,
                             ep_len(&s->peer));
                s->probe_tries++;
                s->probe_at = now;
            }
        }
        if (s->carrier != NULL) {
            int was = s->tcp_paused;
            tcp_flush_session(s);
            if (!was && s->tcp_paused) s->tcp_pause_count++;
            if (was && !s->tcp_paused) s->tcp_resume_count++;
        }
        /* Backpressure only pauses flushing when the active tx path is the
         * paused TCP carrier; never skip tick() or stall an alternate UDP path. */
        int path = vlink_conn_tx_path(s->conn);
        if (!s->tcp_only && (!s->carrier || (s->tcp_path_idx >= 0 && path != s->tcp_path_idx)) &&
            vlink_conn_path_id(s->conn, path) != VLINK_PATH_RELAY_ID) {
            udp[nudp++] = (vl_egress_peer){s->conn, s};
            continue;
        }
        if (!s->tcp_paused || (s->tcp_path_idx >= 0 && path != s->tcp_path_idx))
            (void)vlink_conn_flush(s->conn, now, session_send, s);
        (void)vlink_conn_tick(s->conn, now, session_send, s);
    }
    (void)vl_egress_flush(udp, nudp, &node->udp_cursor, now, session_send);
    for (unsigned k = 0; k < nudp; ++k) {
        vlink_session *s = udp[k].ctx;
        (void)vlink_conn_tick(s->conn, now, session_send, s);
    }
    /* Carrier housekeeping: free slots held by dead or idle connections. A
     * connection that never delivered a frame, or whose session already died,
     * would otherwise hold a slot forever and the next connection is closed. */
    {
        /* Sample the clock here: last_ms may have been stamped after the `now`
         * taken at the top of this poll, and an unsigned difference would
         * underflow into "idle for ages" and close a fresh connection. */
        uint64_t t = node_now(node);
        for (i = 0; i < MAX_TCP_CONNS; i++) {
            struct tcp_conn *tc = &node->tcp[i];
            if (!carrier_live(tc)) continue;
            if (tc->bound && vlink_session_get_state(tc->bound) == VLINK_CLOSED) {
                tcp_note("sweep", "session-closed", tc->fd,
                         (int)vlink_conn_close_code(tc->bound->conn));
                tcp_conn_close(node, tc);
                continue;
            }
            if (t > tc->last_ms && t >= carrier_expiry(tc)) {
                tcp_note("sweep", tc->bound ? "idle" : "idle-unbound", tc->fd, 0);
                if (tc->bound) tcp_drop(tc->bound, "idle");
                else tcp_conn_close(node, tc);
            }
        }
    }
#ifndef VLINK_OMIT_FORWARD
    /* Accept local TCP connections for listeners and move bridged bytes. */
    {
        int k;
        for (k = 0; k < MAX_FWD_LISTENS; k++) {
            struct fwd_listen *l = &node->listens[k];
            if (!l->used) continue;
            vlink_session *active = l->link ? vl_link_online(l->link) : l->session;
            if (!l->link && vlink_session_get_state(active) == VLINK_CLOSED) {
                vl_sock_close(l->fd);
                *l = (struct fwd_listen){0};
                continue;
            }
            /* Bound admission work even under a continuous offline backlog. */
            for (int accepted = 0; accepted < 16; accepted++) {
                int fd = vl_sock_accept(l->fd, NULL, NULL);
                if (fd < 0) break;
                if (!active || vlink_session_get_state(active) != VLINK_OPEN) {
                    vl_sock_close(fd);
                    continue;
                }
                if (!fwd_nonblock(fd)) {
                    vl_sock_close(fd);
                    break;
                }
                fd_nosigpipe(fd);
                {
                    vlink_stream *st = NULL;
                    int c;
                    if (vlink_stream_open(active, l->service, &st) != NULL) {
                        vl_sock_close(fd);
                        break;
                    }
                    for (c = 0; c < MAX_FWD_CONNS; c++) {
                        if (!node->conns[c].used) {
                            memset(&node->conns[c], 0, sizeof node->conns[c]);
                            node->conns[c].used = 1;
                            node->conns[c].fd = fd;
                            node->conns[c].connected = 1; /* it is a TCP peer already */
                            node->conns[c].stream = st;
                            node->conns[c].link = l->link;
                            break;
                        }
                    }
                    if (c == MAX_FWD_CONNS) {
                        (void)vlink_stream_close(st);
                        vl_sock_close(fd);
                    }
                }
            }
        }
    }
    fwd_pump(node);
#endif
#ifndef VLINK_OMIT_TASKS
    for (i = 0; i < node->nsessions; i++) transfer_pump(&node->sessions[i]->transfers);
#endif
    notify_states(node);
    now = node_now(node);
#ifndef VLINK_OMIT_PUNCH
    punch_tick(node, now);
#endif
#ifndef VLINK_OMIT_STUN
    query_tick(node, &node->stun, now);
#endif
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    query_tick(node, &node->rv, now);
#endif
    for (vlink_dial_race *r = node->races; r; r = r->next) race_drive(r, now);
    node->polling = 0;
    vl_links_step(node->links, now);
    return 0;
}

const char *vlink_node_public_key(vlink_node *node) {
    if (!node || !node->secure) return NULL;
    return node->pub_hex;
}

uint16_t vlink_node_udp_port(vlink_node *node) { return node ? node->port : 0; }

uint16_t vlink_node_tcp_port(vlink_node *node) {
    if (!node || node->tcp_fd < 0) return 0;
    return node->cfg.tcp_port;
}

int vlink_node_send_punch(vlink_node *node, const char *host, uint16_t port) {
    if (!node || node->fd < 0 || !host || !*host || port == 0) return -1;
    vl_endpoint dst;
    memset(&dst, 0, sizeof dst);
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        if (node->family != AF_INET6) return -1;
        dst.v6.sin6_family = AF_INET6;
        dst.v6.sin6_port = htons(port);
        dst.v6.sin6_addr = v6;
    } else if (inet_pton(AF_INET, host, &v4) == 1) {
        if (node->family == AF_INET6) {
            if (!node->dual) return -1;
            dst.v6.sin6_family = AF_INET6;
            dst.v6.sin6_port = htons(port);
            dst.v6.sin6_addr.s6_addr[10] = 0xffu;
            dst.v6.sin6_addr.s6_addr[11] = 0xffu;
            memcpy(dst.v6.sin6_addr.s6_addr + 12, &v4, 4);
        } else {
            dst.v4.sin_family = AF_INET;
            dst.v4.sin_port = htons(port);
            dst.v4.sin_addr = v4;
        }
    } else {
        return -1;
    }
    int ok = 0;
    uint8_t noise[48];
    for (int i = 0; i < 3; ++i) {
        uint8_t len_b = 0;
        if (vl_random_bytes(&len_b, 1) != 0) return -1;
        size_t plen = 16u + (size_t)(len_b % 33u); /* Random length 16..48 B: zero fixed size or magic */
        if (vl_random_bytes(noise, plen) != 0) return -1;
        if (sendto(node->fd, noise, plen, 0, &dst.sa, ep_len(&dst)) == (ssize_t)plen)
            ok = 1;
    }
    return ok ? 0 : -1;
}

const char *vlink_local_port(vlink_node *node) {
    static char buf[8];
    if (!node) return NULL;
    snprintf(buf, sizeof buf, "%u", (unsigned)node->port);
    return buf;
}

void vlink_node_set_accept(vlink_node *node, vlink_accept_fn callback, void *ctx) {
    if (!node) return;
    node->accept = callback;
    node->accept_ctx = ctx;
}

static const char *connect_ex(vlink_node *node, const char *host, uint16_t port,
                              const uint8_t *psk, uint8_t mode, const uint8_t *expect_pub,
                              vlink_state_fn callback, void *ctx, vlink_session **out,
                              int tcp_fd) {
    vl_endpoint peer;
    vlink_session *s;
    uint64_t cid_i;
    uint64_t cid_r;

    if (out) *out = NULL;
    if (!node || (!host && tcp_fd < 0)) return "bad-request";

    if (!host) memset(&peer, 0, sizeof peer); /* application-provided byte stream */
    else if (!ep_parse(&peer, host, port) || (tcp_fd < 0 && !ep_for_udp(&peer, node->family, node->dual)))
        return "bad-address";

    cid_i = node_rng(node);
    cid_r = node_rng(node);
    s = session_new(node, VLINK_ROLE_DIALER, cid_i, cid_r, &peer, psk, mode, expect_pub);
    if (!s) {
        if (tcp_fd >= 0) vl_sock_close(tcp_fd);
        return "busy";
    }
    s->callback = callback;
    s->ctx = ctx;
    if (tcp_fd >= 0) {
        if (install_tcp(s, tcp_fd, 1)) {
            s->callback = NULL;
            s->notified_closed = s->dead = 1;
            vlink_conn_close(s->conn, 0x07, "busy");
            return "busy";
        }
    } else if (node->secure) {
        uint8_t probe[PROBE_LEN];
        build_probe(probe);
        (void)sendto(node->fd, probe, PROBE_LEN, 0, (const struct sockaddr *)&peer, ep_len(&peer));
        s->probe_pending = 1;
        s->probe_at = node_now(node);
        s->probe_tries = 1;
    }
    if (out) *out = s;
    return NULL;
}

const char *vlink_connect(vlink_node *node, const char *host, uint16_t port,
                          vlink_state_fn callback, void *ctx, vlink_session **out) {
    return connect_ex(node, host, port, node ? node->psk : NULL,
                      node && node->cfg.mode ? node->cfg.mode : 0x01, NULL, callback, ctx, out,
                      -1);
}

size_t vlink_node_peer_count(const vlink_node *node) {
    return node && node->identity ? vlink_identity_peer_count(node->identity) : 0;
}

vlink_result vlink_node_peer_at(const vlink_node *node, size_t index, vlink_peer *out) {
    if (!node || !out) return VLINK_E_INVALID_ARGUMENT;
    if (!node->identity) return VLINK_E_UNSUPPORTED;
    return vlink_identity_peer_at(node->identity, index, out) ? VLINK_E_NOT_FOUND : VLINK_OK;
}

vlink_result vlink_node_peer(const vlink_node *node, const char *device_id, vlink_peer *out) {
    uint8_t pub[32];
    if (!node || !out || vlink_identity_parse_id(device_id, pub)) return VLINK_E_INVALID_ARGUMENT;
    if (!node->identity) return VLINK_E_UNSUPPORTED;
    return vlink_identity_peer(node->identity, pub, out) ? VLINK_E_NOT_FOUND : VLINK_OK;
}

vlink_result vlink_session_peer(const vlink_session *s, vlink_peer *out) {
    if (!s || !out) return VLINK_E_INVALID_ARGUMENT;
    if (!s->node->identity) return VLINK_E_UNSUPPORTED;
    if (vlink_conn_state(s->conn) == VLINK_CONN_CLOSED) return VLINK_E_CLOSED;
    if (s->last_state != VLINK_OPEN || s->sas_active) return VLINK_E_WOULD_BLOCK;
    const uint8_t *pub = vlink_conn_peer_static(s->conn);
    if (!pub || vlink_identity_peer(s->node->identity, pub, out)) return VLINK_E_NOT_PAIRED;
    return VLINK_OK;
}

vlink_result vlink_node_forget_peer(vlink_node *node, const char *device_id) {
    uint8_t pub[32];
    if (!node || vlink_identity_parse_id(device_id, pub)) return VLINK_E_INVALID_ARGUMENT;
    if (!node->identity) return VLINK_E_UNSUPPORTED;
    if (!vlink_identity_has_peer(node->identity, pub)) return VLINK_E_NOT_FOUND;
    if (vlink_identity_forget(node->identity, pub)) return VLINK_E_IDENTITY;
    /* An opt-in service lease, unlike a bare connection, requires a current grant. */
    for (int i = 0; i < node->nsessions; ++i) {
        vlink_session *s = node->sessions[i];
        const uint8_t *peer = s->owner ? vlink_conn_peer_static(s->conn) : NULL;
        if (peer && !memcmp(peer, pub, sizeof pub))
            s->owner->invalidate(s->owner->ctx, VLINK_E_NOT_PAIRED);
    }
#ifndef VLINK_OMIT_FORWARD
    vl_links_forget(node->links);
#endif
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    for (int i = 0; i < node->nsessions; i++) {
        vlink_session *s = node->sessions[i];
        if (s->relay_role && !relay_live(s)) vlink_relay_stop(s);
    }
#endif
#ifndef VLINK_OMIT_FORWARD
    for (int i = 0; i < MAX_FWD_SERVICES; i++) {
        struct fwd_service *svc = &node->services[i];
        if (svc->has_allow && !memcmp(pub, svc->allow_pub, 32)) svc->has_allow = 0;
    }
    fwd_enforce(node);
#endif
    return VLINK_OK;
}

static const char *pairing_host(const vlink_pairing *p, char *buf, socklen_t cap) {
    if (!p->naddrs) return NULL;
    if (p->is_v6) return inet_ntop(AF_INET6, p->ipv6, buf, cap);
    struct in_addr ip;
    ip.s_addr = htonl(p->addrs[0]);
    return inet_ntop(AF_INET, &ip, buf, cap);
}

static vlink_result dial_start(vlink_node *node, const vlink_dial_options *opts,
                               const uint8_t *expected, vlink_session **out) {
    vlink_pairing p;
    vl_endpoint peer = {0};
    char address[INET6_ADDRSTRLEN];
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!node || !opts || opts->struct_size < offsetof(vlink_dial_options, udp_timeout_ms) + sizeof(uint32_t))
        return VLINK_E_INVALID_ARGUMENT;
    if (!node->secure || opts->version != 1) return VLINK_E_UNSUPPORTED;
    if ((unsigned)opts->transport > VLINK_TRANSPORT_TCP) return VLINK_E_INVALID_ARGUMENT;
    if (expected && opts->pairing_text) return VLINK_E_INVALID_ARGUMENT;
    if (expected && !vlink_identity_has_peer(node->identity, expected)) return VLINK_E_NOT_PAIRED;
    const char *host = opts->host;
    uint16_t udp = opts->udp_port;
    uint16_t tcp = opts->transport == VLINK_TRANSPORT_UDP ? 0 : opts->tcp_port;
    if (opts->pairing_text) {
        if (vlink_pairing_decode(opts->pairing_text, &p)) return VLINK_E_INVALID_ARGUMENT;
        if (!udp) udp = p.port;
        if (!host) host = pairing_host(&p, address, sizeof address);
    }
    int primary = opts->transport == VLINK_TRANSPORT_TCP || !udp;
    if ((primary && !tcp) || !ep_parse(&peer, host, primary ? tcp : udp) ||
        (!primary && !ep_for_udp(&peer, node->family, node->dual)))
        return VLINK_E_INVALID_ARGUMENT;
    uint32_t budget = opts->timeout_ms ? opts->timeout_ms : 12000;
    uint32_t delay = opts->udp_timeout_ms ? opts->udp_timeout_ms : (budget > 4000 ? 2000 : budget / 2);
    if (!primary && tcp && (!delay || delay >= budget)) return VLINK_E_INVALID_ARGUMENT;

    uint64_t now = node_now(node);
    if (now > UINT64_MAX - budget) return VLINK_E_INVALID_ARGUMENT;
    uint64_t local = node_rng(node), remote = node_rng(node);
    vlink_session *s = session_new(node, VLINK_ROLE_DIALER, local, remote, &peer,
        opts->pairing_text ? p.secret : node->psk, opts->pairing_text ? 0x02 : 0x01,
        opts->pairing_text ? p.pub : expected);
    if (!s) return VLINK_E_WOULD_BLOCK;
    if (opts->pairing_text) snprintf(s->peer_name, sizeof s->peer_name, "%.*s", (int)p.name_len, p.name);
    s->dial_deadline = now + budget;
    s->dial_tcp_port = tcp;
    snprintf(s->retry_host, sizeof s->retry_host, "%s", host);
    if (primary) {
        s->tcp_only = 1;
        s->retry_fd = tcp_start(host, tcp);
        if (s->retry_fd < 0) vlink_conn_close(s->conn, 0x07, "connect-failed");
        else s->dial_connecting = 1;
    } else {
        uint8_t probe[PROBE_LEN];
        build_probe(probe);
        (void)sendto(node->fd, probe, sizeof probe, 0, (const struct sockaddr *)&peer, ep_len(&peer));
        s->probe_pending = 1;
        s->probe_at = now;
        s->probe_tries = 1;
        if (tcp) s->fallback_at = now + delay;
    }
    *out = s;
    return VLINK_OK;
}

vlink_result vlink_dial(vlink_node *node, const vlink_dial_options *opts, vlink_session **out) {
    return dial_start(node, opts, NULL, out);
}

vlink_result vlink_dial_peer(vlink_node *node, const char *device_id,
                             const vlink_dial_options *opts, vlink_session **out) {
    uint8_t pub[32];
    if (out) *out = NULL;
    if (vlink_identity_parse_id(device_id, pub)) return VLINK_E_INVALID_ARGUMENT;
    return dial_start(node, opts, pub, out);
}

static void race_drop(vlink_dial_race *r, int i) {
    vlink_session *s = r->attempts[i];
    if (!s) return;
    if (!s->dead) vlink_session_close(s);
    vlink_session_release(s);
    r->attempts[i] = NULL;
}

static vlink_result race_start(vlink_dial_race *r, const vlink_path_action *a, uint64_t now) {
    int i = a->start;
    const vlink_endpoint *ep = &r->endpoints[i];
    vl_endpoint addr;
    char host[VL_HOST_CAP];
    if (!ep_import(&addr, ep) || !ep_host(&addr, host, sizeof host)) return VLINK_E_INVALID_ARGUMENT;
    vlink_dial_options opts = VLINK_DIAL_OPTIONS_INIT;
    opts.host = host;
    opts.timeout_ms = (uint32_t)(a->deadline_ms - now);
    if (r->tcp_mask & (1u << i)) {
        opts.transport = VLINK_TRANSPORT_TCP;
        opts.tcp_port = ep->port;
    } else {
        opts.transport = VLINK_TRANSPORT_UDP;
        opts.udp_port = ep->port;
    }
    vlink_result rc = dial_start(r->node, &opts, r->expected, &r->attempts[i]);
    if (rc) return rc;
    vlink_session *s = r->attempts[i];
    s->private_attempt = 1;
    vlink_conn_defer_finish(s->conn);
    s->dial_deadline = a->deadline_ms;
    vlink_session_retain(s); /* fresh slot, held until take/drop */
    return VLINK_OK;
}

static int race_unicast(const vl_endpoint *addr) {
    if (addr->sa.sa_family == AF_INET6) {
        const struct in6_addr *ip = &addr->v6.sin6_addr;
        return !IN6_IS_ADDR_UNSPECIFIED(ip) && !IN6_IS_ADDR_MULTICAST(ip) && !IN6_IS_ADDR_V4MAPPED(ip) &&
               !!IN6_IS_ADDR_LINKLOCAL(ip) == !!addr->v6.sin6_scope_id;
    }
    return addr->sa.sa_family == AF_INET && addr->v4.sin_addr.s_addr &&
           ntohl(addr->v4.sin_addr.s_addr) < 0xe0000000u;
}

static vlink_result race_check(vlink_node *node, const char *id, uint32_t timeout, uint8_t pub[32],
                               uint64_t *now) {
    if (!node || !id || !timeout || vlink_identity_parse_id(id, pub)) return VLINK_E_INVALID_ARGUMENT;
    if (!node->secure || node->fd < 0) return VLINK_E_UNSUPPORTED;
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    if (!vlink_identity_has_peer(node->identity, pub)) return VLINK_E_NOT_PAIRED;
    int count = 0;
    for (vlink_dial_race *it = node->races; it; it = it->next) count++;
    if (count >= MAX_SESSIONS) return VLINK_E_WOULD_BLOCK;
    *now = node_now(node);
    return *now > UINT64_MAX - timeout ? VLINK_E_INVALID_ARGUMENT : VLINK_OK;
}


static void race_drive(vlink_dial_race *r, uint64_t now) {
    if (r->status != VLINK_E_WOULD_BLOCK) return;
    int failed = -1;
    for (;;) {
        int completed = failed, valid = 0;
        failed = -1;
        if (completed < 0) {
            for (int i = 0; i < VLINK_MAX_PATHS; i++) {
                vlink_session *s = r->attempts[i];
                if (!s) continue;
                const uint8_t *key = vlink_conn_candidate_key(s->conn);
                if (key) {
                    completed = i;
                    valid = !memcmp(key, r->expected, 32) && vlink_identity_has_peer(r->node->identity, key);
                    break;
                }
                if (s->dead) completed = i;
            }
        }
        vlink_path_action a;
        int done = vlink_path_race_step(r->scheduler, now, completed, valid, &a);
        if (done < 0) {
            r->status = VLINK_E_INVALID_ARGUMENT;
            for (int i = 0; i < VLINK_MAX_PATHS; i++) race_drop(r, i);
            return;
        }
        for (int i = 0; i < VLINK_MAX_PATHS; i++) {
            if ((a.cancel_mask & (1u << i)) || (completed == i && i != a.winner)) race_drop(r, i);
        }
        if (done) {
            r->winner = a.winner;
            r->status = a.winner >= 0 ? VLINK_OK : now >= r->end ? VLINK_E_TIMEOUT : VLINK_E_UNREACHABLE;
            return;
        }
        r->wake = a.wake_ms;
        if (a.start >= 0 && race_start(r, &a, now)) failed = a.start;
        if (completed < 0 && failed < 0) return;
    }
}

vlink_result vlink_dial_race_open(vlink_node *node, const char *device_id,
                                  const vlink_policy_input *policy, const vlink_endpoint *endpoints,
                                  uint32_t timeout_ms, vlink_dial_race **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    uint8_t pub[32];
    if (!policy || !endpoints || policy->npaths < 1 || policy->npaths > VLINK_MAX_PATHS ||
        (unsigned)policy->mode > VLINK_MODE_DIRECT_ONLY) return VLINK_E_INVALID_ARGUMENT;
    vlink_policy_input in = *policy;
    vlink_result rc = race_check(node, device_id, timeout_ms, pub, &in.now_ms);
    if (rc) return rc;
    unsigned tcp = 0, used = 0;
    vl_endpoint checked[VLINK_MAX_PATHS];
    for (int i = 0; i < in.npaths; i++) {
        if (!in.paths[i].used) continue;
        int kind = in.paths[i].kind;
        vl_endpoint addr;
        if (kind == VLINK_PATH_TCP) tcp |= 1u << i;
        else if (kind != VLINK_PATH_LAN && kind != VLINK_PATH_IPV6 && kind != VLINK_PATH_PUNCH)
            return VLINK_E_UNSUPPORTED;
        if (!endpoints[i].port || !ep_import(&addr, &endpoints[i]) ||
            (kind == VLINK_PATH_IPV6 && endpoints[i].family != VLINK_IPV6))
            return VLINK_E_INVALID_ARGUMENT;
        if (!race_unicast(&addr)) return VLINK_E_INVALID_ARGUMENT;
        if (kind != VLINK_PATH_TCP && !ep_for_udp(&addr, node->family, node->dual)) return VLINK_E_INVALID_ARGUMENT;
        for (int j = 0; j < i; j++) {
            if ((used & (1u << j)) && !!(tcp & (1u << j)) == (kind == VLINK_PATH_TCP) &&
                same_peer(&checked[j], &addr)) return VLINK_E_INVALID_ARGUMENT;
        }
        checked[i] = addr;
        used |= 1u << i;
    }
    if (!used) return VLINK_E_INVALID_ARGUMENT;
    vlink_dial_race *r = calloc(1, sizeof *r);
    if (!r) return VLINK_E_NO_MEMORY;
    r->scheduler = vlink_path_race_open(&in, timeout_ms);
    if (!r->scheduler) { free(r); return VLINK_E_NO_MEMORY; }
    r->node = node;
    r->tcp_mask = tcp;
    /* Do not turn filtered, pinned-out, costly or backed-off candidates into
     * a side connection. Race losers themselves are never committed. */
    if ((in.mode == VLINK_MODE_AUTO || in.mode == VLINK_MODE_DIRECT_ONLY) && in.pin < 0) {
        for (int i = 0; i < in.npaths; ++i) {
            const vlink_path *p = &in.paths[i];
            if ((tcp & (1u << i)) && (!p->cost_metered || in.allow_metered) &&
                p->backoff_until_ms <= in.now_ms && p->state != VLINK_PATH_DEGRADED &&
                p->state != VLINK_PATH_BACKOFF) r->standby_mask |= 1u << i;
        }
    }
    r->status = VLINK_E_WOULD_BLOCK;
    r->end = in.now_ms + timeout_ms;
    memcpy(r->expected, pub, sizeof pub);
    memcpy(r->endpoints, endpoints, (size_t)in.npaths * sizeof *endpoints);
    r->next = node->races;
    node->races = r;
    race_drive(r, in.now_ms);
    *out = r;
    return VLINK_OK;
}

vlink_result vlink_dial_race_take(vlink_dial_race *r, vlink_session **out, int *index) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!r) return VLINK_E_INVALID_ARGUMENT;
    if (r->node->polling) return VLINK_E_WOULD_BLOCK;
    if (r->status != VLINK_OK) return r->status;
    vlink_session *s = r->attempts[r->winner];
    uint64_t now = node_now(r->node);
    const uint8_t *key = vlink_conn_candidate_key(s->conn);
    if (now >= r->end || now >= s->dial_deadline) r->status = VLINK_E_TIMEOUT;
    else if (!key) r->status = VLINK_E_CLOSED;
    else if (memcmp(key, r->expected, 32) || !vlink_identity_has_peer(r->node->identity, key))
        r->status = VLINK_E_NOT_PAIRED;
    else if (vlink_conn_commit_finish(s->conn, session_send, s, now)) r->status = VLINK_E_IO;
    if (r->status) {
        race_drop(r, r->winner);
        return r->status;
    }
    s->opened = 1;
    s->last_state = VLINK_OPEN;
    s->dial_deadline = 0;
    s->private_attempt = 0;
    if (r->node->activity) {
        vl_conn_network(s->conn, r->node->network, now);
        (void)vl_conn_activity(s->conn, r->node->activity, now);
        if (!(r->tcp_mask & (1u << r->winner))) {
            for (int i = 0; i < VLINK_MAX_PATHS; ++i) {
                if (!(r->standby_mask & (1u << i))) continue;
                if (!vlink_session_maintain_tcp(s, &r->endpoints[i])) {
                    s->automatic_tcp = 1;
                    break;
                }
            }
        }
    }
    r->attempts[r->winner] = NULL;
    r->status = VLINK_E_CLOSED;
    vlink_session_release(s);
    if (index) *index = r->winner;
    *out = s;
    return VLINK_OK;
}

void vlink_dial_race_close(vlink_dial_race *r) {
    if (!r) return;
    vlink_dial_race **link = &r->node->races;
    while (*link != r) link = &(*link)->next;
    *link = r->next;
    for (int i = 0; i < VLINK_MAX_PATHS; i++) race_drop(r, i);
    vlink_path_race_close(r->scheduler);
    free(r);
}

int vlink_session_retain(vlink_session *session) {
    if (!session || session->pins == UINT32_MAX) return -1;
    session->pins++;
    return 0;
}

int vlink_session_release(vlink_session *session) {
    if (!session || session->pins <= (uint32_t)(session->owner != NULL)) return -1;
    session->pins--;
    return 0;
}

vlink_result vl_session_claim(vlink_session *s, vl_session_owner *owner) {
    if (!s || !owner || !owner->invalidate || !owner->rx.data || !owner->rx.cap ||
        owner->rx.state != VL_SLOT_EMPTY) return VLINK_E_INVALID_ARGUMENT;
    if (!s->node->secure) return VLINK_E_IDENTITY;
    if (vlink_session_get_state(s) == VLINK_CLOSED) return VLINK_E_CLOSED;
    if (s->dedicated || s->private_attempt || s->sas_active || vl_links_own(s->node->links, s) ||
        task_owns_bulk(s) || vlink_conn_xfer_active(s->conn) || vlink_conn_xfer_buffered(s->conn))
        return VLINK_E_WOULD_BLOCK;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (s->relay_role && s->relay_role != RELAY_INNER) return VLINK_E_WOULD_BLOCK;
#endif
#ifndef VLINK_OMIT_FORWARD
    for (int i = 0; i < MAX_FWD_LISTENS; ++i)
        if (s->node->listens[i].used && s->node->listens[i].session == s) return VLINK_E_WOULD_BLOCK;
#endif
    for (int i = 0; i < MAX_CHANS; ++i) if (s->chans[i].used) return VLINK_E_WOULD_BLOCK;
    if (vlink_session_retain(s)) return VLINK_E_WOULD_BLOCK;
    s->owner = owner;
    s->dedicated = 1;
    s->framed = 1;
    /* A late claim may already have bytes to dispatch. A fresh dial must
     * wait for its transport, not keep the host's next timeout at zero. */
    s->drain_pending = s->last_state == VLINK_OPEN;
    return VLINK_OK;
}

void vl_session_unclaim(vlink_session *s, vl_session_owner *owner) {
    if (!s || s->owner != owner || !owner) return;
    s->owner = NULL;
    s->drain_pending = 0;
    (void)vlink_session_release(s);
}

int vl_session_control_drained(const vlink_session *s) {
    return !s->tcp_outlen && vl_conn_control_drained(s->conn);
}

/* Application I/O on a leased session goes through the matching owner only.
 * Transport management (including changing path or disconnecting) stays live. */
vlink_result vl_session_write(vlink_session *s, const vl_session_owner *owner,
                              uint8_t type, const void *data, size_t len) {
    if (!s || !owner || s->owner != owner) return VLINK_E_CLOSED;
    if (len > VLINK_MESSAGE_MAX || (!data && len)) return VLINK_E_INVALID_ARGUMENT;
    if (s->dial_deadline) return VLINK_E_WOULD_BLOCK;
    return vlink_result_from_reason(vlink_conn_queue_msg(s->conn, type, data, len));
}

vlink_result vl_session_send_latest(vlink_session *s, const vl_session_owner *owner,
                                    uint64_t key, uint16_t ttl, const void *data, size_t len) {
    if (!s || !owner || s->owner != owner) return VLINK_E_CLOSED;
    if (!data || !len || len > 1100) return VLINK_E_INVALID_ARGUMENT;
    return vlink_result_from_reason(vlink_conn_send_dgram(s->conn, VLINK_LANE_R, key, ttl,
                                                        node_now(s->node), data, len));
}

vlink_result vl_session_recv_latest(vlink_session *s, const vl_session_owner *owner,
                                    void *buf, size_t cap, size_t *len) {
    if (!s || !owner || s->owner != owner) return VLINK_E_CLOSED;
    if (!len || (!buf && cap)) return VLINK_E_INVALID_ARGUMENT;
    size_t n = vlink_conn_recv_lane(s->conn, VLINK_LANE_R, buf, cap);
    if (n == SIZE_MAX) return VLINK_E_WOULD_BLOCK;
    *len = n;
    return n > cap ? VLINK_E_BUFFER_TOO_SMALL : VLINK_OK;
}

void vlink_session_close(vlink_session *session) {
    if (!session) return;
    retry_cancel(session);
    session->dial_connecting = session->probe_pending = 0;
    session->dial_deadline = session->fallback_at = 0;
    vlink_conn_close(session->conn, 0x01, "closed");
}

vlink_session_state vlink_session_get_state(vlink_session *session) {
    int st;
    if (!session) return VLINK_CLOSED;
    st = vlink_conn_state(session->conn);
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (st == VLINK_CONN_OPEN && session->relay_only && !session->relay_confirmed) return VLINK_CONNECTING;
#endif
    if (st == VLINK_CONN_OPEN) return VLINK_OPEN;
    if (st == VLINK_CONN_CLOSED) return VLINK_CLOSED;
    return VLINK_CONNECTING;
}

const char *vlink_session_send(vlink_session *session, const void *buf, size_t len) {
    if (!session) return "closed";
    if (len && !buf) return "bad-request";
    /* Async dials wait for admission; legacy sessions keep their original
     * pre-open queue semantics. */
    if (session->dial_deadline || session->owner) return "busy";
    return vlink_conn_queue(session->conn, buf, len);
}

const char *vlink_session_finish(vlink_session *session) {
    if (!session) return "closed";
    if (session->dial_deadline || session->owner) return "busy";
    return vlink_conn_finish(session->conn);
}

int vlink_session_eof(vlink_session *session) {
    if (!session) return 1;
    return vlink_conn_eof(session->conn);
}

size_t vlink_session_recv(vlink_session *session, void *buf, size_t cap) {
    if (!session) return 0;
    /* Compare-code pairing owns the stream until both users confirm. */
    if (session->sas_active || session->dedicated) return 0;
    return vlink_conn_read(session->conn, buf, cap);
}

static int tcp_connect_host(const char *host, uint16_t port, int timeout_ms);

const char *vlink_session_attach_tcp(vlink_node *node, vlink_session *session, const char *host,
                                     uint16_t port) {
    int fd;
    const char *err;
    if (!node || !session || session->node != node || !host || port == 0) return "bad-request";
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (session->relay_only) return "not-enabled";
#endif
    if (session->dial_deadline) return "busy";
    if (session->carrier != NULL) return "busy";
    /* Attaching a carrier is an explicit call, and the three failure modes found
     * on real devices are fixed and covered: losing a carrier no longer closes
     * the session, the loss-based migration is verified by a deterministic sim
     * test, and a WAN run completes byte-exact (docs/08 §8.16-§8.19). The knob
     * stays so a deployment can turn it off. */
    if (getenv("VLINK_DISABLE_MULTICARRIER")) return "not-enabled";
    fd = tcp_connect_host(host, port, 1000);
    if (fd < 0) return "connect-failed";
    err = install_tcp(session, fd, 0);
    if (err) return err;
    retry_cancel(session);
    snprintf(session->retry_host, sizeof session->retry_host, "%s", host);
    session->retry_port = port;
    return NULL;
}

/* Takes ownership of fd even on failure. */
static const char *install_tcp(vlink_session *session, int fd, int primary) {
    vlink_node *node = session->node;
    struct tcp_conn *tc = carrier_register(node, fd, session);
    if (!tc) {
        tcp_note("attach-close", "no-free-slot", fd, 0);
        vl_sock_close(fd);
        return "no-free-slot";
    }
    if (tcp_bind_session(session, tc, primary, !primary && session->maintain_tcp) != 0) {
        session->carrier = NULL;
        carrier_release(tc);
        return "bind-failed";
    }
    if (primary) {
        if (node->secure) vlink_conn_begin_handshake(session->conn);
        return NULL;
    }
    /* Send a first authenticated frame before the peer's unbound idle sweep. */
    session->retry_at = 0;
    session->attached_at = node_now(node);
    (void)vlink_conn_path_probe(session->conn, VLINK_PATH_TCP_ID, session->attached_at);
    return NULL;
}

static vlink_result carrier_copy(vlink_node *node, int fd, int *copy) {
    struct sockaddr_storage addr;
    socklen_t len = sizeof addr;
    int type = 0;
    socklen_t size = sizeof type;
#ifndef _WIN32
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || !(flags & O_NONBLOCK)) return VLINK_E_INVALID_ARGUMENT;
#endif
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_STREAM ||
        getpeername(fd, (struct sockaddr *)&addr, &len)) return VLINK_E_INVALID_ARGUMENT;
    if (!node->secure) return VLINK_E_UNSUPPORTED;
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    *copy = vl_sock_dup(fd);
    if (*copy < 0) return VLINK_E_IO;
#ifdef _WIN32
    (void)vl_sock_set_nonblock(*copy);
#endif
    fd_nosigpipe(*copy);
    return VLINK_OK;
}

vlink_result vlink_carrier_accept_fd(vlink_node *node, int fd) {
    int copy;
    if (!node || !node->accept) return VLINK_E_INVALID_ARGUMENT;
    vlink_result rc = carrier_copy(node, fd, &copy);
    if (rc) return rc;
    if (carrier_register(node, copy, NULL)) return VLINK_OK;
    vl_sock_close(copy);
    return VLINK_E_WOULD_BLOCK;
}

static int valid_io(const vlink_carrier_io *io) {
    return io && io->read && io->write && io->close;
}

vlink_result vlink_carrier_accept_io(vlink_node *node, const vlink_carrier_io *io) {
    if (!node || !node->accept || !valid_io(io)) return VLINK_E_INVALID_ARGUMENT;
    if (!node->secure) return VLINK_E_UNSUPPORTED;
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    struct tcp_conn *tc = carrier_register(node, -1, NULL);
    if (!tc) return VLINK_E_WOULD_BLOCK;
    tc->io = *io;
    return VLINK_OK;
}

static vlink_result carrier_dial(vlink_node *node, int fd, const vlink_carrier_io *io,
                                 const char *text, const char *id, vlink_session **out) {
    vlink_pairing p;
    uint8_t expected[32];
    int copy = -1;
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!node || !!text == !!id) return VLINK_E_INVALID_ARGUMENT;
    if (!node->secure) return VLINK_E_UNSUPPORTED;
    if (text) {
        if (pairing_stream_decode(text, &p)) return VLINK_E_INVALID_ARGUMENT;
    } else {
        if (vlink_identity_parse_id(id, expected)) return VLINK_E_INVALID_ARGUMENT;
        if (!vlink_identity_has_peer(node->identity, expected)) return VLINK_E_NOT_PAIRED;
    }
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    if (!io) {
        vlink_result rc = carrier_copy(node, fd, &copy);
        if (rc) return rc;
    }
    struct tcp_conn *tc = carrier_register(node, copy, NULL);
    if (!tc) {
        if (copy >= 0) vl_sock_close(copy);
        return VLINK_E_WOULD_BLOCK;
    }
    vl_endpoint peer = {0};
    uint64_t local = node_rng(node), remote = node_rng(node);
    vlink_session *s = session_new(node, VLINK_ROLE_DIALER, local, remote, &peer,
                                   text ? p.secret : node->psk, text ? 0x02 : 0x01,
                                   text ? p.pub : expected);
    if (!s || tcp_bind_session(s, tc, 1, 0)) {
        carrier_release(tc);
        if (s) {
            s->carrier = NULL;
            s->notified_closed = s->dead = 1;
            vlink_conn_close(s->conn, 0x07, "bind-failed");
        }
        return VLINK_E_WOULD_BLOCK;
    }
    tc->bound = s;
    if (io) tc->io = *io;
    if (text) snprintf(s->peer_name, sizeof s->peer_name, "%.*s", (int)p.name_len, p.name);
    vlink_conn_begin_handshake(s->conn);
    *out = s;
    return VLINK_OK;
}

vlink_result vlink_carrier_dial_fd(vlink_node *node, int fd, const char *text,
                                   const char *id, vlink_session **out) {
    return carrier_dial(node, fd, NULL, text, id, out);
}

vlink_result vlink_carrier_dial_io(vlink_node *node, const vlink_carrier_io *io,
                                   const char *text, const char *id, vlink_session **out) {
    if (!valid_io(io)) {
        if (out) *out = NULL;
        return VLINK_E_INVALID_ARGUMENT;
    }
    return carrier_dial(node, -1, io, text, id, out);
}

static vlink_result standby_ready(vlink_session *s) {
    if (!s) return VLINK_E_INVALID_ARGUMENT;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (s->relay_only) return VLINK_E_UNSUPPORTED;
#endif
    if (!s->node->secure || s->tcp_only || s->node->fd < 0 || getenv("VLINK_DISABLE_MULTICARRIER"))
        return VLINK_E_UNSUPPORTED;
    if (vlink_session_get_state(s) == VLINK_CLOSED) return VLINK_E_CLOSED;
    if (s->node->polling || s->last_state != VLINK_OPEN || s->sas_active || s->carrier || s->retry_at ||
        s->retry_fd >= 0 || s->dial_deadline)
        return VLINK_E_WOULD_BLOCK;
    int count = vlink_conn_path_count(s->conn);
    if (count == 4) {
        int i = 0;
        while (i < count && vlink_conn_path_id(s->conn, i) != VLINK_PATH_TCP_ID) i++;
        if (i == count) return VLINK_E_WOULD_BLOCK;
    }
    return VLINK_OK;
}

static vlink_result attach_stream(vlink_session *s, int fd, const vlink_carrier_io *io) {
    vlink_result rc = standby_ready(s);
    if (rc) return rc;
    int copy = -1;
    if (!io && (rc = carrier_copy(s->node, fd, &copy))) return rc;
    struct tcp_conn *tc = carrier_register(s->node, copy, s);
    if (!tc) {
        if (copy >= 0) vl_sock_close(copy);
        return VLINK_E_WOULD_BLOCK;
    }
    /* Do not transfer callback ownership until every fallible step succeeds. */
    if (tcp_bind_session(s, tc, 0, 1)) {
        s->carrier = NULL;
        carrier_release(tc);
        return VLINK_E_NO_MEMORY;
    }
    if (io) tc->io = *io;
    s->attached_at = node_now(s->node);
    (void)vlink_conn_path_probe(s->conn, VLINK_PATH_TCP_ID, s->attached_at);
    return VLINK_OK;
}

vlink_result vlink_carrier_attach_fd(vlink_session *s, int fd) {
    return attach_stream(s, fd, NULL);
}

vlink_result vlink_carrier_attach_io(vlink_session *s, const vlink_carrier_io *io) {
    if (!valid_io(io)) return VLINK_E_INVALID_ARGUMENT;
    return attach_stream(s, -1, io);
}

vlink_result vlink_session_maintain_tcp(vlink_session *s, const vlink_endpoint *endpoint) {
    vl_endpoint addr;
    char host[VL_HOST_CAP];
    if (!s || !endpoint || !endpoint->port || !ep_import(&addr, endpoint) || !race_unicast(&addr) ||
        !ep_host(&addr, host, sizeof host)) return VLINK_E_INVALID_ARGUMENT;
    vlink_result rc = standby_ready(s);
    if (rc) return rc;
    snprintf(s->retry_host, sizeof s->retry_host, "%s", host);
    s->retry_port = endpoint->port;
    s->maintain_tcp = 1;
    s->retry_at = node_now(s->node);
    if (!s->retry_at) s->retry_at = 1;
    return VLINK_OK;
}

vlink_result vlink_session_path_snapshot(vlink_session *s, int i, vlink_path_snapshot *out) {
    if (!s || !out || i < 0 || i >= vlink_conn_path_count(s->conn)) return VLINK_E_INVALID_ARGUMENT;
    *out = (vlink_path_snapshot){vlink_conn_path_id(s->conn, i), vlink_conn_path_validated(s->conn, i),
        i == vlink_conn_path_active(s->conn), s->sent_packets[i], s->received_packets[i]};
    return VLINK_OK;
}

void vlink_session_drop_tcp(vlink_session *session) {
    if (!session) return;
    if (session->dial_connecting) {
        vlink_session_close(session);
        return;
    }
    session->dial_tcp_port = 0;
    session->fallback_at = 0;
    retry_cancel(session);
    if (session->carrier != NULL) tcp_drop(session, "api");
}

int vlink_session_prefer_tcp(vlink_session *session, int on) {
    if (!session || !session->conn || session->dial_deadline) return -1;
    if (on) {
        if (session->carrier == NULL) return -1;
        return vlink_conn_path_use(session->conn, VLINK_PATH_TCP_ID);
    }
    /* Back to the first UDP path. */
    if (vlink_conn_path_count(session->conn) < 2) return -1;
    return vlink_conn_path_use(session->conn, vlink_conn_path_id(session->conn, 0));
}

void vlink_session_ping(vlink_session *session) {
    if (session && !session->dial_deadline) vlink_conn_ping(session->conn);
}

const char *vlink_session_send_probe(vlink_session *session, uint32_t seq) {
    uint8_t be[4];
    if (!session) return "closed";
    be[0] = (uint8_t)(seq >> 24);
    be[1] = (uint8_t)(seq >> 16);
    be[2] = (uint8_t)(seq >> 8);
    be[3] = (uint8_t)seq;
    if (session->dial_deadline) return "busy";
    return vlink_conn_queue_msg(session->conn, VLINK_MSG_PROBE, be, sizeof be);
}

void vlink_session_stats(vlink_session *session, vlink_stats *out) {
    if (!session || !out) return;
    vlink_conn_get_stats(session->conn, out);
}

char *vlink_pairing_text(vlink_node *node, int ttl_s) {
    vlink_pairing p;
    char text[800];
    char *out;
    uint64_t now;
    int i;

    if (!node || !node->secure) return NULL;
    memset(&p, 0, sizeof p);
    for (i = 0; i < 32; i += 8) {
        uint64_t r = node_rng(node);
        memcpy(p.secret + i, &r, 8);
    }
    memcpy(p.pub, vlink_identity_pub(node->identity), 32);
    p.port = node->port;
    if (node->fd >= 0) {
        vl_endpoint local = {0};
        socklen_t len = sizeof local;
        if (getsockname(node->fd, &local.sa, &len)) return NULL;
        if (local.sa.sa_family == AF_INET6) {
            p.is_v6 = 1;
            if (!IN6_IS_ADDR_UNSPECIFIED(&local.v6.sin6_addr) && !IN6_IS_ADDR_LINKLOCAL(&local.v6.sin6_addr)) {
                p.naddrs = 1;
                memcpy(p.ipv6, &local.v6.sin6_addr, 16);
            }
        } else {
            p.naddrs = 1;
            p.addrs[0] = local.v4.sin_addr.s_addr ? ntohl(local.v4.sin_addr.s_addr) : INADDR_LOOPBACK;
        }
    }
    {
        const char *name = vlink_identity_name(node->identity);
        size_t len = strlen(name);
        if (len > 255) len = 255;
        memcpy(p.name, name, len);
        p.name_len = len;
    }
    if ((node->fd < 0 ? pairing_stream_encode : vlink_pairing_encode)(&p, text, sizeof text)) return NULL;

    if (ttl_s <= 0) ttl_s = 600;
    now = node_now(node);
    memcpy(node->pending_secret, p.secret, 32);
    node->pending_expires = now + (uint64_t)ttl_s * 1000ull;
    node->pending_valid = 1;

    out = (char *)malloc(strlen(text) + 1);
    if (!out) return NULL;
    memcpy(out, text, strlen(text) + 1);
    return out;
}

void vlink_pairing_cancel(vlink_node *node) {
    if (!node) return;
    node->pending_valid = 0;
    node->pending_expires = 0;
    memset(node->pending_secret, 0, sizeof node->pending_secret);
}

const char *vlink_pair_with_text_host(vlink_node *node, const char *text, const char *host,
                                      vlink_state_fn callback, void *ctx, vlink_session **out) {
    vlink_pairing p;
    char addr[INET6_ADDRSTRLEN];
    const char *err;
    vlink_session *s = NULL;

    if (out) *out = NULL;
    if (!node || !node->secure) return "not-supported";
    if (!text || vlink_pairing_decode(text, &p) != 0) return "not-a-pairing-text";

    if (!host) host = pairing_host(&p, addr, sizeof addr);
    if (!host) return "bad-address";
    err = connect_ex(node, host, p.port, p.secret, 0x02, p.pub, callback, ctx, &s, -1);
    if (err) return err;
    s->pairing = 1;
    snprintf(s->peer_name, sizeof s->peer_name, "%.*s", (int)p.name_len, p.name);
    if (out) *out = s;
    return NULL;
}

static int tcp_start(const char *host, uint16_t port) {
    vl_endpoint a;
    int fd;
    if (!ep_parse(&a, host, port)) return -1;
    fd = socket(a.sa.sa_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fd_nosigpipe(fd);

    /* Options before connect: setting them on a freshly connected socket left
     * it in a state where the first write returned EPIPE on macOS. */
    {
        int one = 1;
        /* 256 KiB capped the socket's unacknowledged data at ~1 MiB/s on a
         * 250 ms path (measured); the BDP there is ~1 MiB, so give the socket
         * room to fill it. */
        int snd = 4 << 20;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof snd);
    }
    if (vl_sock_set_nonblock(fd) < 0) {
        vl_sock_close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&a, ep_len(&a)) != 0 && errno != EINPROGRESS) {
        vl_sock_close(fd);
        return -1;
    }
    return fd;
}

static int tcp_connected(const struct pollfd *pfd) {
    int error = 0;
    socklen_t len = sizeof error;
    return (pfd->revents & POLLOUT) && !(pfd->revents & (POLLHUP | POLLERR | POLLNVAL)) &&
           getsockopt(pfd->fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && !error;
}

static int tcp_connect_host(const char *host, uint16_t port, int timeout_ms) {
    int fd = tcp_start(host, port);
    struct pollfd pfd = {fd, POLLOUT, 0};
    if (fd < 0) return -1;
    if (poll(&pfd, 1, timeout_ms) <= 0 || !tcp_connected(&pfd)) {
        vl_sock_close(fd);
        return -1;
    }
    return fd;
}

const char *vlink_connect_tcp(vlink_node *node, const char *host, uint16_t port,
                              vlink_state_fn callback, void *ctx, vlink_session **out) {
    int fd;
    if (out) *out = NULL;
    if (!node || !host) return "bad-request";
    fd = tcp_connect_host(host, port, 10000);
    if (fd < 0) return "connect";
    return connect_ex(node, host, port, node->psk, node->cfg.mode ? node->cfg.mode : 0x01, NULL,
                      callback, ctx, out, fd);
}

const char *vlink_pair_with_text_tcp(vlink_node *node, const char *text, const char *host,
                                     uint16_t port, vlink_state_fn callback, void *ctx,
                                     vlink_session **out) {
    vlink_pairing p;
    const char *err;
    vlink_session *s = NULL;
    int fd;

    if (out) *out = NULL;
    if (!node || !node->secure) return "not-supported";
    if (!text || vlink_pairing_decode(text, &p) != 0) return "not-a-pairing-text";
    if (!host) return "bad-address";
    fd = tcp_connect_host(host, port, 10000);
    if (fd < 0) return "connect";
    err = connect_ex(node, host, port, p.secret, 0x02, p.pub, callback, ctx, &s, fd);
    if (err) return err;
    s->pairing = 1;
    snprintf(s->peer_name, sizeof s->peer_name, "%.*s", (int)p.name_len, p.name);
    if (out) *out = s;
    return NULL;
}

const char *vlink_pair_with_text_port(vlink_node *node, const char *text, const char *host,
                                      uint16_t udp_port, vlink_state_fn callback, void *ctx,
                                      vlink_session **out) {
    vlink_session *s = NULL;
    vlink_pairing p;
    const char *err;
    if (out) *out = NULL;
    if (!node || !text || !host) return "bad-request";
    if (!node->secure) return "not-supported";
    if (vlink_pairing_decode(text, &p) != 0) return "not-a-pairing-text";
    err = connect_ex(node, host, udp_port ? udp_port : p.port, p.secret, 0x02, p.pub, callback,
                     ctx, &s, -1);
    if (err) return err;
    s->pairing = 1;
    snprintf(s->peer_name, sizeof s->peer_name, "%.*s", (int)p.name_len, p.name);
    if (out) *out = s;
    return NULL;
}

const char *vlink_pair_with_text_auto(vlink_node *node, const char *text, const char *host,
                                      uint16_t udp_port, uint16_t tcp_port, uint32_t timeout_ms,
                                      uint32_t settle_ms, int *used_tcp, vlink_state_fn callback,
                                      void *ctx, vlink_session **out) {
    vlink_session *s = NULL;
    vlink_pairing p;
    const char *err;
    uint64_t t0;

    if (out) *out = NULL;
    if (used_tcp) *used_tcp = 0;
    if (!node || !text || !host) return "bad-request";
    if (node->polling) return "busy";
    if (!node->secure) return "not-supported";
    if (vlink_pairing_decode(text, &p) != 0) return "not-a-pairing-text";
    if (tcp_port == 0) return "bad-request"; /* no carrier to fall back to */
    if (timeout_ms == 0) timeout_ms = 2000;
    if (settle_ms == 0) settle_ms = 1500;

    /* Preferred carrier first: UDP (the text's port unless overridden). */
    err = connect_ex(node, host, udp_port ? udp_port : p.port, p.secret, 0x02, p.pub, callback,
                     ctx, &s, -1);
    if (err) return err;
    s->pairing = 1;
    snprintf(s->peer_name, sizeof s->peer_name, "%.*s", (int)p.name_len, p.name);
    t0 = node_now(node);
    while (node_now(node) - t0 < timeout_ms) {
        (void)vlink_poll(node, 20);
        if (vlink_session_get_state(s) == VLINK_OPEN) break;
        if (vlink_session_get_state(s) == VLINK_CLOSED) break;
    }

    if (vlink_session_get_state(s) == VLINK_OPEN) {
        /* Opened, but a UDP path can open and still be unusable (measured: 83%
         * loss, 0.10 MiB/s). Probe it for a moment and compare what came back
         * with what went out before choosing the initial active path. */
        vlink_stats s0, s1;
        uint64_t sent, recv;
        uint64_t t1 = node_now(node);
        int k;
        vlink_session_stats(s, &s0);
        for (k = 0; node_now(node) - t1 < settle_ms; k++) {
            (void)vlink_poll(node, 20);
            if ((k % 5) == 0) (void)vlink_session_send_probe(s, (uint32_t)(k / 5));
            if (vlink_session_get_state(s) == VLINK_CLOSED) break;
        }
        vlink_session_stats(s, &s1);
        sent = s1.packets_sent - s0.packets_sent;
        recv = s1.packets_received - s0.packets_received;
        if (getenv("VLINK_DEBUG_TCP"))
            fprintf(stderr,
                    "vlink: settle sent=%llu recv=%llu retx=%llu lost=%llu srtt=%llu rto=%llu\n",
                    (unsigned long long)sent, (unsigned long long)recv,
                    (unsigned long long)(s1.retransmits - s0.retransmits),
                    (unsigned long long)(s1.lost_packets - s0.lost_packets),
                    (unsigned long long)s1.srtt_ms, (unsigned long long)s1.rto_ms);
        /* Healthy paths return one ACK per probe (measured: 18/18 on loopback);
         * a path dropping most packets returns about half (16/9 at 70% loss).
         * The probes ride the control stream, so retransmissions and measured
         * loss count too — a path that silently drops them shows up here even
         * when the ACK ratio alone would pass. */
        {
            uint64_t retx = s1.retransmits - s0.retransmits;
            uint64_t lost = s1.lost_packets - s0.lost_packets;
            int bad = (recv * 4 < sent * 3) || retx >= 2 || lost >= 2;
            if (vlink_session_get_state(s) == VLINK_OPEN) {
                /* An open session already consumed its pairing text. Keep it
                 * even if TCP is unavailable; don't dial a second session. */
                err = vlink_session_attach_tcp(node, s, host, tcp_port);
                if (err && !strcmp(err, "connect-failed") && strlen(host) < sizeof s->retry_host) {
                    snprintf(s->retry_host, sizeof s->retry_host, "%s", host);
                    s->retry_port = tcp_port;
                    retry_schedule(s, node_now(node));
                }
                if (!err && sent >= 4 && bad && vlink_session_prefer_tcp(s, 1) == 0) {
                    if (used_tcp) *used_tcp = 1;
                }
                if (getenv("VLINK_DEBUG_TCP"))
                    fprintf(stderr, "vlink: standby %s%s\n", err ? "unavailable: " : "attached", err ? err : "");
                if (out) *out = s;
                return NULL;
            } else {
                s = NULL;
            }
        }
    }

    /* Not up in time (UDP blocked, throttled or simply slow): drop it and try
     * the reliable carrier. A failed handshake does not consume the one-time
     * pairing secret, so the same text still works. */
    vlink_session_close(s);
    err = vlink_pair_with_text_tcp(node, text, host, tcp_port, callback, ctx, &s);
    if (err) return err;
    if (used_tcp) *used_tcp = 1;
    t0 = node_now(node);
    while (node_now(node) - t0 < 10000) {
        (void)vlink_poll(node, 20);
        if (vlink_session_get_state(s) == VLINK_OPEN) {
            if (out) *out = s;
            return NULL;
        }
        if (vlink_session_get_state(s) == VLINK_CLOSED) return "closed";
    }
    return "timeout";
}

const char *vlink_pair_with_text(vlink_node *node, const char *text, vlink_state_fn callback,
                                 void *ctx, vlink_session **out) {
    return vlink_pair_with_text_host(node, text, NULL, callback, ctx, out);
}

void vlink_free(char *s) { free(s); }

void vlink_node_set_sas(vlink_node *node, vlink_sas_fn callback, void *ctx) {
    if (!node) return;
    node->sas_cb = callback;
    node->sas_ctx = ctx;
}

const char *vlink_pair_with_sas(vlink_node *node, const char *host, uint16_t port,
                                vlink_state_fn callback, vlink_sas_fn sas_callback, void *ctx,
                                vlink_session **out) {
    uint8_t zero[32];
    const char *err;
    vlink_session *s = NULL;

    if (out) *out = NULL;
    if (!node || !node->secure) return "not-supported";
    memset(zero, 0, sizeof zero);
    err = connect_ex(node, host, port, zero, 0x03, NULL, callback, ctx, &s, -1);
    if (err) return err;
    s->pairing = 1;
    s->sas_cb = sas_callback;
    s->sas_ctx = ctx;
    if (out) *out = s;
    return NULL;
}

const char *vlink_sas_confirm(vlink_session *session, int accept) {
    if (!session) return "closed";
    if (!session->sas_active) return "bad-request";
    if (!accept) {
        vlink_conn_close(session->conn, 0x06, "rejected");
        return NULL;
    }
    session->sas_user_confirm = 1;
    if (session->sas_code_shown && !session->sas_sent_confirm) {
        uint8_t one = 1;
        sas_send(session, 0x33, &one, 1);
        session->sas_sent_confirm = 1;
        sas_finish(session);
    }
    return NULL;
}

int vlink_session_paired(vlink_session *session) {
    return session ? session->paired_done : 0;
}

/* ---- lanes and application messages ---- */

const char *vlink_session_send_datagram(vlink_session *session, uint8_t lane,
                                        uint64_t coalesce_key, uint16_t ttl_ms, const void *data,
                                        size_t len) {
    if (!session) return "closed";
    if (session->dial_deadline || session->owner) return "busy";
    return vlink_conn_send_dgram(session->conn, lane, coalesce_key, ttl_ms, node_now(session->node), data,
                                len);
}

size_t vlink_session_recv_datagram(vlink_session *session, uint8_t *lane, uint32_t *seq,
                                   void *buf, size_t cap) {
    if (!session || session->dedicated) return 0;
    return vlink_conn_recv_dgram(session->conn, lane, seq, buf, cap);
}

vlink_result vlink_session_send_message_ex(vlink_session *session, uint8_t type,
                                           const void *payload, size_t len) {
    if (!session) return VLINK_E_INVALID_ARGUMENT;
    return vlink_result_from_reason(vlink_session_send_message(session, type, payload, len));
}

const char *vlink_session_send_message(vlink_session *session, uint8_t type, const void *payload,
                                       size_t len) {
    if (!session) return "closed";
    if (len > VLINK_MESSAGE_MAX || (len && !payload)) return "bad-request";
    if (session->dial_deadline || session->owner) return "busy";
    return vlink_conn_queue_msg(session->conn, type, payload, len);
}

static void stage_message(vl_message_slot *slot, uint8_t type, const uint8_t *data, size_t len) {
    if (len && len <= slot->cap) memcpy(slot->data, data, len);
    slot->type = type;
    slot->len = (uint32_t)len;
    slot->state = VL_SLOT_STAGED;
}

static void session_dispatch_frames(vlink_session *s) {
    if (!s->caps_sent) caps_send(s);
    /* Leave excess frames in reassembly/stream storage. No more stream
     * credit while the recipient holds a slot or a full legacy queue. */
    s->drain_pending = 1;
    for (int left = 16; left && session_has_room(s); --left) {
        if (s->owner && s->appq_len) {
            /* A late claim can follow enable_messages + poll. Preserve the
             * old FIFO prefix, but never add to it once claimed. */
            struct app_msg *m = &s->appq[s->appq_head];
            stage_message(&s->owner->rx, m->type, m->data, m->len);
            free(m->data);
            m->data = NULL;
            s->appq_head = (s->appq_head + 1) % 16;
            --s->appq_len;
            break;
        }
        uint8_t type;
        const uint8_t *data;
        size_t n = vl_frame_next(&s->frames, s->conn, &type, &data);
        if (n == SIZE_MAX) { s->drain_pending = 0; break; }
        if (type == VLINK_MSG_PROBE) {
            if (n == 16 && !memcmp(data, "VLCAPS", 6)) caps_handle(s, data + 6, n - 6);
            else if (n == 10 && !memcmp(data, "VLDRAIN", 7)) {
                s->peer_draining = 1;
                ++s->drain_generation;
                s->peer_drain_grace_s = (uint16_t)(((uint16_t)data[7] << 8) | data[8]);
            }
        } else if (type == VLINK_MSG_CAPS) caps_handle(s, data, n);
        /* Never dispatch service callbacks on a dedicated application stream.
         * The owner checks type, size and authorization before publication. */
        else if (s->owner) stage_message(&s->owner->rx, type, data, n);
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
        else if (type == VLINK_MSG_RELAY_PACKET) relay_receive(s, data, n);
#endif
        else if (type >= VLINK_MSG_CHAN_OPEN && type <= CHAN_ABORT) chan_handle(s, type, data, n);
        else appq_push(s, type, data, n);
    }
    if (!s->owner) {
        for (int k = 0; k < MAX_CHANS; ++k)
            if (s->chans[k].used) chan_flush_updates(&s->chans[k]);
    }
}

/* ---- virtual streams (M4) ---- */

static struct vlink_stream *chan_find(vlink_session *s, uint32_t ch) {
    int i;
    for (i = 0; i < MAX_CHANS; i++) {
        if (s->chans[i].used && s->chans[i].channel == ch) return &s->chans[i];
    }
    return NULL;
}

vlink_stream *vlink_stream_from_channel(vlink_session *session, uint8_t channel) {
    if (!session) return NULL;
    return chan_find(session, channel);
}

static struct vlink_stream *chan_alloc(vlink_session *s, uint32_t ch) {
    struct vlink_stream *st = chan_find(s, ch);
    int i;
    if (st) {
        /* Reuse of a channel number starts a fresh logical stream. */
        free(st->rx);
        *st = (struct vlink_stream){.session = s, .channel = ch, .used = 1};
        return st;
    }
    for (i = 0; i < MAX_CHANS; i++) {
        if (!s->chans[i].used) {
            st = &s->chans[i];
            memset(st, 0, sizeof *st);
            st->session = s;
            st->channel = ch;
            st->used = 1;
            return st;
        }
    }
    return NULL;
}

static void appq_push(vlink_session *s, uint8_t type, const void *data, size_t len) {
    struct app_msg *m;
    m = &s->appq[(s->appq_head + s->appq_len) % 16];
    m->data = (uint8_t *)malloc(len ? len : 1);
    if (!m->data) {
        vlink_conn_close(s->conn, 0x02, "no-memory");
        return;
    }
    memcpy(m->data, data, len);
    m->len = len;
    m->type = type;
    s->appq_len++;
}

vlink_result vlink_session_enable_messages(vlink_session *session) {
    if (!session) return VLINK_E_INVALID_ARGUMENT;
    if (session->owner) return VLINK_E_WOULD_BLOCK;
    if (vlink_session_get_state(session) == VLINK_CLOSED) return VLINK_E_CLOSED;
    session->framed = 1;
    return VLINK_OK;
}

static vlink_result receive_message(vlink_session *session, int filter, uint8_t *type,
                                    void *buf, size_t cap, size_t *len) {
    struct app_msg *m;
    if (!len) return VLINK_E_INVALID_ARGUMENT;
    *len = 0;
    if (!session || (!buf && cap)) return VLINK_E_INVALID_ARGUMENT;
    if (session->dedicated) return session->owner ? VLINK_E_WOULD_BLOCK : VLINK_E_CLOSED;
    session->framed = 1;
    int i = 0;
    while (filter >= 0 && i < session->appq_len &&
           session->appq[(session->appq_head + i) % 16].type != filter) i++;
    if (i == session->appq_len) return vlink_session_get_state(session) == VLINK_CLOSED
        ? VLINK_E_CLOSED : VLINK_E_WOULD_BLOCK;
    m = &session->appq[(session->appq_head + i) % 16];
    *len = m->len;
    if (type) *type = m->type;
    int oversized = m->len > cap;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    /* Only the dedicated offer reader may discard malformed oversized input. */
    if (filter != VLINK_MSG_COORD_OFFER && oversized) return VLINK_E_BUFFER_TOO_SMALL;
#else
    if (oversized) return VLINK_E_BUFFER_TOO_SMALL;
#endif
    if (m->len && !oversized) memcpy(buf, m->data, m->len);
    free(m->data);
    /* Compact the prefix towards the hole. FIFO reads stay O(1). */
    for (; i > 0; i--) {
        session->appq[(session->appq_head + i) % 16] = session->appq[(session->appq_head + i - 1) % 16];
    }
    session->appq[session->appq_head].data = NULL;
    session->appq_head = (session->appq_head + 1) % 16;
    session->appq_len--;
    if (!session->appq_len) session->event_readable = 0;
    return oversized ? VLINK_E_REJECTED : VLINK_OK;
}

#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
vlink_result vlink_coord_take(vlink_session *session, const char *coordinator_id,
                              const char *source_id, const uint8_t tx[12], vlink_endpoint *candidate) {
    uint8_t server[32], from[32], p[64];
    if (!session || !candidate || !tx || vlink_identity_parse_id(coordinator_id, server) ||
        vlink_identity_parse_id(source_id, from) || !memcmp(server, from, 32)) return VLINK_E_INVALID_ARGUMENT;
    vlink_result rc = coord_check(session, server);
    if (rc) return rc;
    if (!vlink_identity_has_peer(session->node->identity, from)) return VLINK_E_NOT_PAIRED;
    size_t len;
    rc = receive_message(session, VLINK_MSG_COORD_OFFER, NULL, p, sizeof p, &len);
    if (rc) return rc;
    vlink_endpoint ep;
    vl_endpoint addr;
    if ((len != 52 && len != 64) || p[0] != 1 || memcmp(p + 1, tx, 12) || memcmp(p + 13, from, 32) ||
        !rv_read_endpoint(p + 45, len - 45, &ep) || !ep_import(&addr, &ep) || !race_unicast(&addr))
        return VLINK_E_REJECTED;
    *candidate = ep;
    return VLINK_OK;
}
#endif

vlink_result vlink_session_recv_message_ex(vlink_session *session, uint8_t *type, void *buf,
                                           size_t cap, size_t *len) {
    return receive_message(session, -1, type, buf, cap, len);
}

size_t vlink_session_recv_message(vlink_session *session, uint8_t *type, void *buf, size_t cap) {
    size_t len;
    return vlink_session_recv_message_ex(session, type, buf, cap, &len) == VLINK_OK ? len : 0;
}

static int channel_tag(vlink_channel_kind kind) {
    if (kind == VLINK_CHANNEL_CONTROL) return VLINK_MSG_CONTROL;
    if (kind == VLINK_CHANNEL_INTERACTIVE) return VLINK_MSG_INTERACTIVE;
    return -1;
}

static uint8_t channel_lane(vlink_channel_kind kind) {
    return kind == VLINK_CHANNEL_REALTIME ? VLINK_LANE_R : VLINK_LANE_T;
}

vlink_result vlink_channel_open(vlink_session *s, vlink_channel_kind kind, vlink_channel **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!s || (unsigned)kind > VLINK_CHANNEL_BACKGROUND) return VLINK_E_INVALID_ARGUMENT;
    if (s->owner) return VLINK_E_WOULD_BLOCK;
    if (vlink_session_get_state(s) == VLINK_CLOSED) return VLINK_E_CLOSED;
    if (channel_tag(kind) >= 0) s->framed = 1;
    s->channels[kind].session = s;
    s->channels[kind].kind = kind;
    *out = &s->channels[kind];
    return VLINK_OK;
}

static vlink_result channel_ready(vlink_channel *ch) {
    if (!ch) return VLINK_E_INVALID_ARGUMENT;
    vlink_session *s = ch->session;
    if (s->owner) return VLINK_E_WOULD_BLOCK;
    if (vlink_session_get_state(s) == VLINK_CLOSED) return VLINK_E_CLOSED;
    return s->last_state == VLINK_OPEN && !s->sas_active ? VLINK_OK : VLINK_E_WOULD_BLOCK;
}

vlink_result vlink_channel_send_latest(vlink_channel *ch, uint64_t key, uint16_t ttl,
                                       const void *data, size_t len) {
    if (!ch || !data || !len || len > 1100) return VLINK_E_INVALID_ARGUMENT;
    if (ch->kind != VLINK_CHANNEL_REALTIME && ch->kind != VLINK_CHANNEL_BACKGROUND)
        return VLINK_E_UNSUPPORTED;
    vlink_result r = channel_ready(ch);
    if (r) return r;
    return vlink_result_from_reason(vlink_session_send_datagram(ch->session, channel_lane(ch->kind),
                                                               key, ttl, data, len));
}

vlink_result vlink_channel_send(vlink_channel *ch, const void *data, size_t len) {
    if (len && !data) return VLINK_E_INVALID_ARGUMENT;
    vlink_result r = channel_ready(ch);
    if (r) return r;
    int tag = channel_tag(ch->kind);
    if (tag >= 0) return vlink_session_send_message_ex(ch->session, (uint8_t)tag, data, len);
    if (ch->kind == VLINK_CHANNEL_BULK) {
        if (!ch->writing) return VLINK_E_INVALID_ARGUMENT;
        if (len > vlink_session_file_space(ch->session)) return VLINK_E_WOULD_BLOCK;
        return vlink_result_from_reason(vlink_session_file_write(ch->session, data, len));
    }
    return vlink_channel_send_latest(ch, 0, 0, data, len);
}

vlink_result vlink_channel_recv(vlink_channel *ch, void *buf, size_t cap, size_t *len) {
    if (!len) return VLINK_E_INVALID_ARGUMENT;
    *len = 0;
    if (!buf && cap) return VLINK_E_INVALID_ARGUMENT;
    vlink_result r = channel_ready(ch);
    if (r) return r;
    vlink_session *s = ch->session;
    int tag = channel_tag(ch->kind);
    if (tag >= 0) return receive_message(s, tag, NULL, buf, cap, len);
    if (ch->kind == VLINK_CHANNEL_BULK) {
        if (!cap) return VLINK_E_INVALID_ARGUMENT;
#ifndef VLINK_OMIT_TASKS
        if (s->transfers.receiver) return VLINK_E_WOULD_BLOCK;
#endif
        *len = vlink_session_file_read(s, buf, cap);
        return *len || vlink_session_file_eof(s) ? VLINK_OK : VLINK_E_WOULD_BLOCK;
    }
    size_t n = vlink_conn_recv_lane(s->conn, channel_lane(ch->kind), buf, cap);
    if (n == SIZE_MAX) return VLINK_E_WOULD_BLOCK;
    *len = n;
    return n > cap ? VLINK_E_BUFFER_TOO_SMALL : VLINK_OK;
}

vlink_result vlink_channel_begin(vlink_channel *ch) {
    vlink_result r = channel_ready(ch);
    if (r) return r;
    if (ch->kind != VLINK_CHANNEL_BULK) return VLINK_E_UNSUPPORTED;
    r = vlink_result_from_reason(vlink_session_file_begin(ch->session));
    if (!r) ch->writing = 1;
    return r;
}

vlink_result vlink_channel_end(vlink_channel *ch) {
    vlink_result r = channel_ready(ch);
    if (r) return r;
    if (ch->kind != VLINK_CHANNEL_BULK) return VLINK_E_UNSUPPORTED;
    if (!ch->writing) return VLINK_E_INVALID_ARGUMENT;
    r = vlink_result_from_reason(vlink_session_file_end(ch->session));
    if (!r) ch->writing = 0;
    return r;
}

static int chan_send(vlink_session *s, uint8_t type, uint32_t ch, const void *data, size_t len) {
    uint8_t buf[1100];
    size_t hlen = chan_encode_id(buf, sizeof buf, ch);
    if (!hlen || len > sizeof buf - hlen) return -1;
    if (len) memcpy(buf + hlen, data, len);
    return vlink_session_send_message(s, type, buf, hlen + len) == NULL ? 0 : -1;
}

/* Updates share reliable ordering with OPEN/DATA/FIN. Keep the newest offset
 * pending if the underlying connection has run out of control credit. */
static void chan_flush_updates(struct vlink_stream *st) {
    if (st->abort_pending) {
        if (!st->session || vlink_session_get_state(st->session) != VLINK_OPEN ||
            chan_send(st->session, CHAN_ABORT, st->channel, NULL, 0) == 0) {
            st->abort_pending = 0;
            chan_maybe_release(st);
        }
        return;
    }
    if (st->mux) {
        if (st->open && st->sent_fin) vl_mux_finish(st->mux);
        if (vl_mux_eof(st->mux)) st->eof = 1;
        chan_maybe_release(st);
        return;
    }
    if (st->fin_pending) {
        uint8_t fbuf[9];
        size_t flen = chan_encode_id(fbuf, sizeof fbuf, st->channel);
        if (flen && !vlink_session_send_message(st->session, VLINK_MSG_CHAN_FIN, fbuf, flen)) {
            st->fin_pending = 0;
            chan_maybe_release(st);
        }
    }
    if (!st->used || !st->windowed || st->eof || st->consumed == st->reported) return;
    uint8_t msg[17];
    size_t mlen = chan_encode_id(msg, sizeof msg - 8, st->channel);
    if (!mlen) return;
    put_be64(msg + mlen, st->consumed);
    if (!vlink_session_send_message(st->session, CHAN_CREDIT, msg, mlen + 8))
        st->reported = st->consumed;
}

static void chan_handle(vlink_session *s, uint8_t type, const uint8_t *payload, size_t plen) {
    uint32_t ch = 0;
    size_t hlen = 0;
    struct vlink_stream *st;

    if (chan_decode_id(payload, plen, &ch, &hlen) != 0) return;
    const uint8_t *body = payload + hlen;
    size_t blen = plen - hlen;
    switch (type) {
    case VLINK_MSG_CHAN_OPEN: {
        char service[64];
        size_t slen;
        if (blen < 1) return;
        /* A peer must never supersede a locally initiated stream. */
        struct vlink_stream *existing = chan_find(s, ch);
        if (!ch || (existing && (existing->initiated || existing->mux))) {
            chan_send(s, VLINK_MSG_CHAN_RESULT, ch, "\0", 1);
            return;
        }
        int native = !!(body[0] & CHAN_MUX_FLAG);
        slen = body[0] & 0x3fu;
        if (!slen || slen > 60 || 1 + slen + (native ? 4 : 0) != blen ||
            memchr(body + 1, 0, slen)) {
            chan_send(s, VLINK_MSG_CHAN_RESULT, ch, "\0", 1);
            return;
        }
        uint32_t sid = 0;
        if (native) {
            for (size_t i = 0; i < 4; ++i) sid = (sid << 8) | body[1 + slen + i];
            if ((sid & 1u) == (unsigned)s->role || !((sid ^ ch) & 1u) || existing ||
                (body[0] & CHAN_WINDOW_FLAG)) {
                chan_send(s, VLINK_MSG_CHAN_RESULT, ch, "\0", 1);
                return;
            }
        }
        memcpy(service, body + 1, slen);
        service[slen] = 0;
#ifndef VLINK_OMIT_FORWARD
        struct fwd_service *svc = find_service(s->node, service);
        if (svc && !fwd_admitted(svc, s)) {
            chan_send(s, VLINK_MSG_CHAN_RESULT, ch, "\0", 1);
            return;
        }
        /* A new OPEN on an existing channel supersedes any old bridge. */
        {
            int k;
            for (k = 0; k < MAX_FWD_CONNS; k++) {
                if (s->node->conns[k].used && s->node->conns[k].stream &&
                    s->node->conns[k].stream->session == s &&
                    s->node->conns[k].stream->channel == ch)
                    /* The channel is being reused: do not FIN the new one. */
                    fwd_conn_close_ex(&s->node->conns[k], 0);
            }
        }
#endif
        st = chan_alloc(s, ch);
        if (!st) {
            chan_send(s, VLINK_MSG_CHAN_RESULT, ch, "\0", 1);
            return;
        }
        st->open = 0;
        if (native) {
            st->mux = vl_mux_open(s->conn, sid);
            if (!st->mux) {
                st->used = 0;
                chan_send(s, VLINK_MSG_CHAN_RESULT, ch, "\0", 1);
                return;
            }
        }
        st->windowed = !!(body[0] & CHAN_WINDOW_FLAG);
#ifndef VLINK_OMIT_FORWARD
        if (svc) {
            for (int k = 0; k < MAX_FWD_CONNS; k++) {
                if (s->node->conns[k].used) continue;
                if (!fwd_conn_setup(s->node, &s->node->conns[k], svc, st)) return;
                break;
            }
        } else
#endif
        if (s->node->service_cb) {
            st->open = s->node->service_cb(s->node->service_ctx, s, service, (uint8_t)ch) != NULL;
        }
        uint8_t accepted = (uint8_t)st->open;
        chan_send(s, VLINK_MSG_CHAN_RESULT, ch, &accepted, 1);
        if (!accepted) {
            st->rejected = 1;
            st->sent_fin = st->eof = 1;
            chan_maybe_release(st);
        }
        break;
    }
    case CHAN_CREDIT:
        st = chan_find(s, ch);
        if (st && st->windowed && blen == 8) {
            uint64_t offset = 0;
            for (int i = 0; i < 8; ++i) offset = (offset << 8) | body[i];
            if (offset > st->peer_read && offset <= st->written) st->peer_read = offset;
        }
        break;
    case VLINK_MSG_CHAN_DATA:
        st = chan_find(s, ch);
        if (!st || st->mux) return;
        {
            size_t n = blen;
            if (st->rx_len + n > (st->windowed ? CHAN_WINDOW : (1u << 20))) {
                /* The reader is too slow: fail the channel instead of
                 * silently dropping bytes from the middle of a stream. */
                chan_send(s, VLINK_MSG_CHAN_FIN, ch, NULL, 0);
                st->eof = 1;
                return;
            }
            if (st->rx_len + n > st->rx_cap) {
                size_t cap = st->rx_cap ? st->rx_cap : 4096;
                uint8_t *p;
                while (cap < st->rx_len + n) cap *= 2;
                p = (uint8_t *)realloc(st->rx, cap);
                if (!p) return;
                st->rx = p;
                st->rx_cap = cap;
            }
            memcpy(st->rx + st->rx_len, body, n);
            st->rx_len += n;
        }
        break;
    case VLINK_MSG_CHAN_FIN:
        st = chan_find(s, ch);
        if (st && !st->mux) {
            st->eof = 1;
            chan_maybe_release(st);
        }
        break;
    case VLINK_MSG_CHAN_RESULT:
        st = chan_find(s, ch);
        if (st && st->initiated && !st->open && blen == 1) {
            if (body[0]) st->open = 1;
            else {
                st->rejected = st->eof = 1;
                chan_maybe_release(st);
            }
        }
        break;
    case CHAN_PRIO:
        st = chan_find(s, ch);
        if (st && st->mux && blen == 1 && body[0] >= 1u && body[0] <= 8u) {
            vl_mux_set_weight(st->mux, body[0]);
        }
        break;
    case CHAN_ABORT:
        st = chan_find(s, ch);
        if (st) {
            int owned_by_fwd = 0;
            st->discard = 1;
            st->rejected = 1;
            st->eof = 1;
            if (st->mux) {
                vl_mux_release(st->mux);
                st->mux = NULL;
            }
            free(st->rx);
            st->rx = NULL;
            st->rx_len = 0;
            st->rx_cap = 0;
#ifndef VLINK_OMIT_FORWARD
            for (int k = 0; k < MAX_FWD_CONNS; ++k) {
                if (s->node->conns[k].used && s->node->conns[k].stream == st) {
                    fwd_conn_close_ex(&s->node->conns[k], 0);
                    owned_by_fwd = 1;
                }
            }
#endif
            /* Only auto-release slots owned exclusively by internal fwd_conn; externally held
             * vlink_stream* slots stay pinned (with zero buffers) until caller calls close/abort! */
            if (owned_by_fwd) {
                st->sent_fin = 1;
                st->fin_pending = 0;
                chan_maybe_release(st);
            }
        }
        break;
    default:
        break;
    }
}

const char *vlink_stream_open(vlink_session *session, const char *service, vlink_stream **out) {
    struct vlink_stream *st = NULL;
    uint32_t ch = 0;
    uint8_t buf[104];
    size_t slen;
    unsigned i;

    if (out) *out = NULL;
    if (!session || !service) return "bad-request";
    if (session->dial_deadline || session->owner) return "busy";
    slen = strlen(service);
    if (!slen || slen > 60) return "bad-request";
    /* Simultaneous OPENs must not replace each other's local stream.
     * Prefer 1-byte channels (1..255) for legacy compactness, scaling seamlessly via varint >= 256. */
    if (!session->next_mux) session->next_mux = VL_MUX_FIRST + (unsigned)session->role;
    if (session->next_mux > UINT32_MAX - 2u) return "closed";
    uint32_t sid = session->next_mux;
    unsigned pool = (unsigned)MAX_CHANS < 127u ? 127u : (unsigned)MAX_CHANS;
    if (pool > 127u && !(session->negotiated_caps & VLINK_CAP_VARINT_CH)) pool = 127u;
    for (i = 0; i < pool; ++i) {
        uint32_t candidate = 1u + (uint32_t)session->role + 2u * (((sid - VL_MUX_FIRST) / 2u + i) % pool);
        if (!chan_find(session, candidate)) {
            ch = candidate;
            break;
        }
    }
    if (ch == 0) return "busy";
    st = chan_alloc(session, ch);
    if (!st) return "busy";
    st->initiated = 1;
    st->mux = vl_mux_open(session->conn, sid);
    if (!st->mux) { st->used = 0; return "busy"; }
    session->next_mux += 2;
    size_t hlen = chan_encode_id(buf, sizeof buf, ch);
    if (!hlen || hlen + 1 + slen + 4 > sizeof buf) {
        vl_mux_release(st->mux);
        st->mux = NULL;
        st->used = 0;
        return "bad-request";
    }
    buf[hlen] = (uint8_t)(slen | CHAN_MUX_FLAG);
    memcpy(buf + hlen + 1, service, slen);
    for (unsigned j = 0; j < 4; ++j) buf[hlen + 1 + slen + j] = (uint8_t)(sid >> (24 - 8 * j));
    const char *err = vlink_session_send_message(session, VLINK_MSG_CHAN_OPEN, buf, hlen + 1 + slen + 4);
    if (err) {
        vl_mux_release(st->mux);
        st->mux = NULL;
        st->used = 0;
        return err;
    }
    session->framed = 1;
    if (out) *out = st;
    return NULL;
}

const char *vlink_stream_write(vlink_stream *stream, const void *data, size_t len) {
    if (!stream || !stream->used) return "closed";
    if (stream->rejected) return "rejected";
    if (stream->sent_fin) return "closed"; /* our direction is finished */
    if (stream->session->dial_deadline) return "busy";
    if (stream->mux) {
        if (!stream->open) return "busy"; /* OPEN must reach the peer before STREAM. */
        if (vlink_conn_state(stream->session->conn) != VLINK_CONN_OPEN) return "closed";
        return vl_mux_write(stream->mux, data, len, node_now(stream->session->node));
    }
    if (len && !data) return "bad-request";
    if (stream->windowed) {
        if (len > CHAN_WINDOW || len > UINT64_MAX - stream->written) return "bad-request";
        if (stream->written - stream->peer_read > CHAN_WINDOW - len) return "busy";
    }
    const char *err = vlink_conn_queue_channel(stream->session->conn, stream->channel, data, len);
    if (!err) stream->written += len;
    return err;
}

size_t vlink_stream_read(vlink_stream *stream, void *buf, size_t cap) {
    size_t n;
    if (stream && stream->mux) {
        if (!stream->open || stream->discard) return 0;
        n = vl_mux_read(stream->mux, buf, cap);
        chan_maybe_release(stream);
        return n;
    }
    if (!stream || !stream->rx_len || !buf || !cap) return 0;
    n = stream->rx_len < cap ? stream->rx_len : cap;
    memcpy(buf, stream->rx, n);
    memmove(stream->rx, stream->rx + n, stream->rx_len - n);
    stream->rx_len -= n;
    stream->consumed += n;
    chan_maybe_release(stream);
    return n;
}

/* Release the slot once both directions are done and nothing is buffered. */
static void chan_maybe_release(struct vlink_stream *st) {
    if (st->mux && !st->rejected && (!vl_mux_finished(st->mux) ||
        (!st->discard && vl_mux_available(st->mux)))) return;
    if (st->abort_pending) return;
    if (st->sent_fin && !st->fin_pending && st->eof && st->rx_len == 0) {
#ifndef VLINK_OMIT_FORWARD
        /* A listener may accept another connection before fwd_pump runs. */
        for (int i = 0; i < MAX_FWD_CONNS; i++) {
            struct fwd_conn *fc = &st->session->node->conns[i];
            if (fc->used && fc->stream == st) return;
        }
#endif
        st->used = 0;
        if (st->mux) {
            vl_mux_release(st->mux);
            st->mux = NULL;
        }
        free(st->rx);
        st->rx = NULL;
        st->rx_len = 0;
        st->rx_cap = 0;
    }
}

const char *vlink_stream_close(vlink_stream *stream) {
    if (!stream || !stream->used) return "closed";
    if (!stream->sent_fin) {
        stream->sent_fin = 1;
        stream->fin_pending = !stream->mux && !stream->rejected;
    }
    chan_flush_updates(stream);
    if (stream->used) chan_maybe_release(stream);
    return NULL;
}

int vlink_stream_eof(vlink_stream *stream) { return stream ? stream->eof : 1; }

int vlink_stream_ready(vlink_stream *stream) {
    return stream && stream->used && stream->open && !stream->rejected;
}

void vlink_stream_set_priority(vlink_stream *stream, uint8_t weight) {
    if (!stream || !stream->used || !stream->mux) return;
    if (weight < 1u) weight = 1u;
    if (weight > 8u) weight = 8u;
    vl_mux_set_weight(stream->mux, weight);
    /* Only emit wire CHAN_PRIO if peer advertised VLINK_CAP_CHAN_PRIO (legacy peers ignore safely). */
    if (stream->session && (stream->session->negotiated_caps & VLINK_CAP_CHAN_PRIO)) {
        (void)chan_send(stream->session, CHAN_PRIO, stream->channel, &weight, 1);
    }
}

void vlink_stream_abort(vlink_stream *stream) {
    if (!stream || !stream->used) return;
    vlink_session *sess = stream->session;
    uint32_t ch = stream->channel;
    stream->discard = 1;
    stream->rejected = 1;
    stream->sent_fin = 1;
    stream->fin_pending = 0;
    stream->eof = 1;
    if (stream->mux) {
        vl_mux_release(stream->mux);
        stream->mux = NULL;
    }
    free(stream->rx);
    stream->rx = NULL;
    stream->rx_len = 0;
    stream->rx_cap = 0;
    if (sess && vlink_session_get_state(sess) == VLINK_OPEN &&
        (sess->negotiated_caps & VLINK_CAP_CHAN_ABORT)) {
        if (chan_send(sess, CHAN_ABORT, ch, NULL, 0) != 0) {
            stream->abort_pending = 1; /* Retry sending CHAN_ABORT on next poll before freeing slot */
            return;
        }
    }
    chan_maybe_release(stream);
}

vlink_result vlink_stream_get_stats(const vlink_stream *stream, vlink_stream_stats *out) {
    if (!stream || !out || out->struct_size < sizeof *out) return VLINK_E_INVALID_ARGUMENT;
    if (!stream->used || stream->rejected) return VLINK_E_CLOSED;
    if (!stream->mux) return VLINK_E_UNSUPPORTED;
    if (!stream->open) return VLINK_E_WOULD_BLOCK;
    vl_mux_stats(stream->mux, node_now(stream->session->node), out);
    if (stream->sent_fin) out->write_space = 0;
    return VLINK_OK;
}

void vlink_node_set_service(vlink_node *node, vlink_service_fn callback, void *ctx) {
    if (!node) return;
    node->service_cb = callback;
    node->service_ctx = ctx;
}

static void put_be64(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

const char *vlink_send_pointer(vlink_session *session, int64_t x_total, int64_t y_total,
                               uint32_t t_ms) {
    uint8_t body[21];
    /* Lane datagrams carry their application type first (docs/03 §6.2). */
    body[0] = VLINK_MSG_POINTER;
    put_be64(body + 1, (uint64_t)x_total);
    put_be64(body + 9, (uint64_t)y_total);
    body[17] = (uint8_t)(t_ms >> 24);
    body[18] = (uint8_t)(t_ms >> 16);
    body[19] = (uint8_t)(t_ms >> 8);
    body[20] = (uint8_t)t_ms;
    return vlink_session_send_datagram(session, VLINK_LANE_R, 1, 120, body, sizeof body);
}

const char *vlink_send_audio(vlink_session *session, uint64_t capture_us, uint32_t seq,
                             const void *data, size_t len) {
    uint8_t body[1120];
    size_t n = len + 14;
    if (n > 1100 || n > sizeof body) return "bad-request";
    body[0] = VLINK_MSG_AUDIO;
    put_be64(body + 1, capture_us);
    body[9] = (uint8_t)(seq >> 24);
    body[10] = (uint8_t)(seq >> 16);
    body[11] = (uint8_t)(seq >> 8);
    body[12] = (uint8_t)seq;
    body[13] = 0; /* codec: 0 = raw PCM */
    memcpy(body + 14, data, len);
    return vlink_session_send_datagram(session, VLINK_LANE_R, 0, 120, body, n);
}

const char *vlink_send_text(vlink_session *session, const char *utf8, size_t len) {
    return vlink_session_send_message(session, VLINK_MSG_TEXT, utf8, len);
}

const char *vlink_send_input(vlink_session *session, const uint8_t *payload, size_t len) {
    return vlink_session_send_message(session, VLINK_MSG_INPUT, payload, len);
}

#ifndef VLINK_OMIT_TASKS
vlink_result vlink_receiver_create(vlink_session *s, uint64_t total, const uint8_t digest[32],
                                   vlink_receiver **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!s || !digest) return VLINK_E_INVALID_ARGUMENT;
    if (s->owner) return VLINK_E_WOULD_BLOCK;
    if (vlink_session_get_state(s) == VLINK_CLOSED) return VLINK_E_CLOSED;
    if (s->last_state != VLINK_OPEN || s->sas_active) return VLINK_E_WOULD_BLOCK;
    return receiver_start(&s->transfers, s->conn, total, digest,
                          s->node->identity ? vlink_identity_pub(s->node->identity) : NULL, out);
}

static vlink_result restore_task(vlink_session *s, const vlink_prefix *p,
                                 vlink_receiver **rx, vlink_transfer **tx) {
    if (!s || !p || (!rx && !tx)) return VLINK_E_INVALID_ARGUMENT;
    if (s->owner) return VLINK_E_WOULD_BLOCK;
    vlink_peer peer;
    vlink_result result = vlink_session_peer(s, &peer);
    if (result) return result;
    return transfer_restore_start(&s->transfers, s->conn, vlink_identity_pub(s->node->identity), p, rx, tx);
}

vlink_result vlink_receiver_restore(vlink_session *s, const vlink_prefix *p, vlink_receiver **out) {
    if (out) *out = NULL;
    return restore_task(s, p, out, NULL);
}

vlink_result vlink_transfer_restore(vlink_session *s, const vlink_prefix *p, vlink_transfer **out) {
    if (out) *out = NULL;
    return restore_task(s, p, NULL, out);
}

vlink_result vlink_transfer_create(vlink_session *s, uint64_t total, vlink_transfer **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!s) return VLINK_E_INVALID_ARGUMENT;
    if (vlink_session_get_state(s) == VLINK_CLOSED) return VLINK_E_CLOSED;
    if (s->owner || s->last_state != VLINK_OPEN || s->sas_active) return VLINK_E_WOULD_BLOCK;
    return transfer_enqueue(&s->transfers, s->conn, total, out);
}
#endif

static int task_owns_bulk(const vlink_session *s) {
#ifdef VLINK_OMIT_TASKS
    (void)s;
    return 0;
#else
    return s->transfers.count || s->transfers.receiver;
#endif
}

const char *vlink_session_file_begin(vlink_session *session) {
    const char *err;
    if (!session) return "closed";
    if (session->dial_deadline || session->owner) return "busy";
    if (task_owns_bulk(session)) return "busy";
    err = vlink_conn_xfer_open(session->conn);
    if (err) return err;
    return NULL;
}

uint64_t vlink_session_file_acked(vlink_session *session) {
    return session ? vlink_conn_xfer_acked(session->conn) : 0;
}

const char *vlink_session_file_write(vlink_session *session, const void *data, size_t len) {
    if (!session) return "closed";
    if (session->dial_deadline || session->owner) return "busy";
    if (task_owns_bulk(session)) return "busy";
    return vlink_conn_xfer_write(session->conn, data, len);
}

const char *vlink_session_file_end(vlink_session *session) {
    if (!session) return "closed";
    if (session->dial_deadline || session->owner) return "busy";
    if (task_owns_bulk(session)) return "busy";
    return vlink_conn_xfer_finish(session->conn);
}

size_t vlink_session_file_read(vlink_session *session, void *buf, size_t cap) {
    if (!session || session->dedicated) return 0;
#ifndef VLINK_OMIT_TASKS
    if (session->transfers.receiver) return 0;
#endif
    return vlink_conn_xfer_read(session->conn, buf, cap);
}

int vlink_session_file_active(vlink_session *session) {
    return session ? vlink_conn_xfer_active(session->conn) : 0;
}

int vlink_session_file_eof(vlink_session *session) {
    return session ? vlink_conn_xfer_eof(session->conn) : 0;
}

size_t vlink_session_file_space(vlink_session *session) {
    return session && !session->owner && !session->dial_deadline && !task_owns_bulk(session)
        ? vlink_conn_xfer_space(session->conn) : 0;
}

int vlink_session_path_add(vlink_session *session, const char *host, uint16_t port,
                           uint32_t path_id) {
    vl_endpoint addr;
    if (!session || !host || !port || !path_id || path_id == VLINK_PATH_TCP_ID ||
        path_id == VLINK_PATH_RELAY_ID) return -1;
    if (session->dial_deadline || session->npaths >= 4) return -1;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (session->relay_only) return -1;
#endif
    for (int i = 0; i < session->npaths; i++) if (session->paths[i].id == path_id) return -1;

    /* Resolve before touching the path table: a bad host must not burn a
     * slot or leave an address-less path behind. */
    if (!ep_parse(&addr, host, port) || !ep_for_udp(&addr, session->node->family, session->node->dual))
        return -1;
    if (vlink_conn_path_add(session->conn, path_id) != 0) return -1;
    session->paths[session->npaths].id = path_id;
    session->paths[session->npaths].addr = addr;
    session->npaths++;
    return 0;
}

vlink_result vlink_node_set_network(vlink_node *node, unsigned flags) {
    const unsigned valid = VLINK_NET_METERED | VLINK_NET_CONSTRAINED | VLINK_NET_LOW_POWER |
                           VLINK_NET_UNAVAILABLE | VLINK_NET_CHANGED;
    if (!node || (flags & ~valid)) return VLINK_E_INVALID_ARGUMENT;
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    if ((node->network & VLINK_NET_UNAVAILABLE) && !(flags & VLINK_NET_UNAVAILABLE))
        flags |= VLINK_NET_CHANGED;
    unsigned previous = node->network;
    node->network = flags & ~(unsigned)VLINK_NET_CHANGED;
    uint64_t now = node_now(node);
    for (int i = 0; i < node->nsessions; ++i) {
        vlink_session *s = node->sessions[i];
        if (s->private_attempt || vlink_session_get_state(s) != VLINK_OPEN) continue;
        vl_conn_network(s->conn, flags, now);
        if (s->automatic_tcp && s->retry_at && (previous != node->network || (flags & VLINK_NET_CHANGED))) {
            if (s->retry_fd >= 0) vl_sock_close(s->retry_fd);
            s->retry_fd = -1;
            s->retry_at = now ? now : 1;
            s->retry_delay = 0;
        }
    }
    return VLINK_OK;
}

vlink_result vlink_node_set_activity(vlink_node *node, vlink_activity mode) {
    if (!node || (unsigned)mode > VLINK_ACTIVITY_RESUME) return VLINK_E_INVALID_ARGUMENT;
    if (node->polling) return VLINK_E_WOULD_BLOCK;
    node->activity = mode == VLINK_ACTIVITY_RESUME ? VLINK_ACTIVITY_INTERACTIVE : mode;
    uint64_t now = node_now(node);
    for (int i = 0; i < node->nsessions; ++i) {
        vlink_session *s = node->sessions[i];
        if (!s->private_attempt && vlink_session_get_state(s) == VLINK_OPEN) {
            if (s->automatic_tcp && s->retry_at && standby_paused(s) && s->retry_fd >= 0) {
                vl_sock_close(s->retry_fd);
                s->retry_fd = -1;
                s->retry_at = now ? now : 1;
            }
            vl_conn_network(s->conn, node->network, now);
            (void)vl_conn_activity(s->conn, mode, now);
        }
    }
    return VLINK_OK;
}

vlink_result vlink_session_set_activity(vlink_session *s, vlink_activity mode) {
    if (!s) return VLINK_E_INVALID_ARGUMENT;
    if (s->node->polling) return VLINK_E_WOULD_BLOCK;
    if (vlink_session_get_state(s) != VLINK_OPEN) return VLINK_E_CLOSED;
    uint64_t now = node_now(s->node);
    vl_conn_network(s->conn, s->node->network, now);
    return vl_conn_activity(s->conn, mode, now);
}

vlink_result vlink_session_path_quality(vlink_session *s, int index, vlink_path_quality *out) {
    if (!s || !out) return VLINK_E_INVALID_ARGUMENT;
    if (vlink_session_get_state(s) != VLINK_OPEN) return VLINK_E_CLOSED;
    return vl_conn_quality(s->conn, index, node_now(s->node), out);
}

int vlink_session_path_probe(vlink_session *session, uint32_t path_id) {
    if (!session) return -1;
    if (session->dial_deadline) return -1;
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (session->relay_only && path_id != VLINK_PATH_RELAY_ID) return -1;
#endif
    return vlink_conn_path_probe(session->conn, path_id, node_now(session->node));
}

int vlink_session_path_use(vlink_session *session, uint32_t path_id) {
    if (!session) return -1;
    if (session->dial_deadline) return -1;
    return vlink_conn_path_use(session->conn, path_id);
}

int vlink_session_set_redundant(vlink_session *session, int on, uint32_t backup_path_id) {
    if (!session) return -1;
    if (session->dial_deadline) return -1;
    return vlink_conn_set_redundant(session->conn, on, backup_path_id);
}

int vlink_session_path_count(vlink_session *session) {
    return session ? vlink_conn_path_count(session->conn) : 0;
}

int vlink_session_path_validated(vlink_session *session, int index) {
    return session ? vlink_conn_path_validated(session->conn, index) : 0;
}

uint32_t vlink_session_path_srtt(vlink_session *session, int index) {
    return session ? vlink_conn_path_srtt(session->conn, index) : 0;
}

#ifndef VLINK_OMIT_FORWARD
const char *vlink_forward_add(vlink_node *node, const char *service, const char *target_host,
                              uint16_t target_port) {
    struct fwd_service *svc = NULL;
    int i;

    if (!node || !service || !*service || !target_host || !target_port || strlen(service) > 31)
        return "bad-request";
    vl_endpoint target;
    if (!ep_parse(&target, target_host, target_port) || !race_unicast(&target)) return "bad-address";
    svc = find_service(node, service);
    if (svc && same_peer(&svc->target, &target)) return NULL;
    if (!svc) {
        for (i = 0; i < MAX_FWD_SERVICES; i++) {
            if (!node->services[i].used) {
                svc = &node->services[i];
                memset(svc, 0, sizeof *svc);
                svc->used = 1;
                break;
            }
        }
    }
    if (!svc) return "busy";
    snprintf(svc->name, sizeof svc->name, "%s", service);
    svc->target = target;
    svc->has_allow = svc->allow_any = 0;
    fwd_enforce(node);
    return NULL;
}

const char *vlink_forward_allow(vlink_node *node, const char *service, const char *peer_pub_hex) {
    struct fwd_service *svc;
    uint8_t pub[32] = {0};

    if (!node || !service || !*service) return "bad-request";
    svc = find_service(node, service);
    if (!svc) return "not-found";
    if (!node->identity) return "not-supported";
    if (peer_pub_hex && vlink_identity_parse_id(peer_pub_hex, pub)) return "bad-request";
    memcpy(svc->allow_pub, pub, sizeof pub);
    svc->allow_any = !peer_pub_hex;
    svc->has_allow = peer_pub_hex != NULL;
    fwd_enforce(node);
    return NULL;
}

vlink_result vlink_forward_revoke(vlink_node *node, const char *service) {
    if (!node || !service || !*service || strlen(service) > 31) return VLINK_E_INVALID_ARGUMENT;
    struct fwd_service *svc = find_service(node, service);
    if (!svc) return VLINK_E_NOT_FOUND;
    svc->has_allow = svc->allow_any = 0;
    fwd_enforce(node);
    return VLINK_OK;
}

vlink_result vlink_forward_remove(vlink_node *node, const char *service) {
    vlink_result rc = vlink_forward_revoke(node, service);
    if (rc != VLINK_OK) return rc;
    struct fwd_service *svc = find_service(node, service);
    *svc = (struct fwd_service){0};
    return VLINK_OK;
}

static const char *fwd_listen(vlink_node *node, vlink_session *session, vlink_link *link,
                              const char *host, uint16_t port, const char *service, uint16_t *actual_port) {
    struct fwd_listen *l = NULL;
    vl_endpoint addr;
    int fd;
    int one = 1;
    int i;

    if (actual_port) *actual_port = 0;
    if (!node || !host || !service) return "bad-request";
    if (!link) {
        if (!session || session->node != node) return "bad-request";
        if (vlink_session_get_state(session) == VLINK_CLOSED) return "closed";
        if (session->last_state != VLINK_OPEN || session->sas_active || session->private_attempt) return "busy";
    }
    if (!*service || strlen(service) > 31) return "bad-request";
    if (!ep_parse(&addr, host, port)) return "bad-address";
    int dual = addr.sa.sa_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&addr.v6.sin6_addr);
    if (!dual && !(addr.sa.sa_family == AF_INET && !addr.v4.sin_addr.s_addr) && !race_unicast(&addr))
        return "bad-address";
    for (i = 0; i < MAX_FWD_LISTENS; i++) {
        if (!node->listens[i].used) {
            l = &node->listens[i];
            break;
        }
    }
    if (!l) return "busy";

    fd = socket(addr.sa.sa_family, SOCK_STREAM, 0);
    if (fd < 0) return "busy";
#ifdef _WIN32
    if (setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &one, sizeof one)) {
        vl_sock_close(fd);
        return "bind-failed";
    }
#else
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
#ifdef SO_REUSEPORT
    /* Restrict port sharing to explicit reuse-mode loopback listeners. */
    if (node->reuse_port && port && !strcmp(host, "127.0.0.1") &&
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0) {
        vl_sock_close(fd);
        return "reuse-port-failed";
    }
#endif
    if (!fwd_nonblock(fd) || ep_bind(fd, &addr, dual) || listen(fd, 8)) {
        vl_sock_close(fd);
        return "bind-failed";
    }
    if (actual_port) {
        vl_endpoint local;
        socklen_t len = sizeof local;
        vlink_endpoint ep;
        if (getsockname(fd, &local.sa, &len) || !ep_export(&local, &ep)) {
            vl_sock_close(fd);
            return "bind-failed";
        }
        *actual_port = ep.port;
    }
    memset(l, 0, sizeof *l);
    l->used = 1;
    l->fd = fd;
    l->session = session;
    l->link = link;
    snprintf(l->service, sizeof l->service, "%s", service);
    return NULL;
}

const char *vlink_forward_listen(vlink_node *node, vlink_session *session, const char *host,
                                 uint16_t port, const char *service, uint16_t *actual_port) {
    if (session && session->owner) return "busy";
    return fwd_listen(node, session, NULL, host, port, service, actual_port);
}

vlink_result vl_forward_bind_link(vlink_node *node, vlink_link *link, const char *host,
                                  uint16_t port, const char *service, uint16_t *actual_port) {
    return vlink_result_from_reason(fwd_listen(node, NULL, link, host, port, service, actual_port));
}

void vlink_session_stop_listeners(vlink_session *session) {
    if (!session) return;
    for (int i = 0; i < MAX_FWD_LISTENS; ++i) {
        struct fwd_listen *l = &session->node->listens[i];
        if (l->used && l->session == session) {
            vl_sock_close(l->fd);
            memset(l, 0, sizeof *l);
        }
    }
}

unsigned vlink_session_forward_count(const vlink_session *session) {
    if (!session) return 0;
    unsigned count = 0;
    for (int i = 0; i < MAX_FWD_CONNS; ++i) {
        const struct fwd_conn *fc = &session->node->conns[i];
        if (fc->used && fc->stream && fc->stream->session == session) ++count;
    }
    return count;
}

int vlink_node_debug_fwd_conns(vlink_node *node) {
    int i;
    int n = 0;
    if (!node) return 0;
    for (i = 0; i < MAX_FWD_CONNS; i++) {
        if (node->conns[i].used) n++;
    }
    return n;
}
#endif

int vlink_session_shadow_json(vlink_session *session, char *buf, size_t cap) {
    vlink_stats st;
    vlink_conn_dbg dbg;
    int path;
    if (!session || !buf || cap == 0) return -1;
    memset(&st, 0, sizeof st);
    memset(&dbg, 0, sizeof dbg);
    vlink_conn_get_stats(session->conn, &st);
    vlink_conn_debug(session->conn, node_now(session->node), &dbg);
    path = vlink_conn_current_path(session->conn);
    /* The congestion and retransmit breakdown matters when the carrier is a
     * reliable stream: retransmits there are misdetected loss, not loss. */
    return snprintf(buf, cap,
                    "{\"state\":%d,\"path\":%d,\"srtt_ms\":%u,\"sent\":%llu,\"recv\":%llu,"
                    "\"retx\":%llu,\"reason\":\"%s\",\"cwnd\":%u,\"srtt\":%u,\"rto\":%u,"
                    "\"inflight\":%d,\"fast_retx\":%llu,\"rto_retx\":%llu,"
                    "\"spurious_retx\":%llu,\"unacked_xfer\":%d,\"pacer_blocked\":%llu,"
                    "\"tcp_outlen\":%zu,\"tcp_outcap\":%zu,\"tcp_paused\":%d,"
                    "\"tcp_pause_count\":%llu,\"tcp_resume_count\":%llu,\"close\":\"%s\"}",
                    (int)vlink_session_get_state(session), path,
                    (unsigned)vlink_conn_path_srtt(session->conn, path),
                    (unsigned long long)st.packets_sent, (unsigned long long)st.packets_received,
                    (unsigned long long)st.retransmits, vlink_conn_policy_reason(session->conn),
                    (unsigned)dbg.cwnd, (unsigned)dbg.srtt, (unsigned)dbg.rto, dbg.ninflight,
                    (unsigned long long)dbg.fast_retx, (unsigned long long)dbg.rto_retx,
                    (unsigned long long)dbg.spurious_retx, dbg.unacked_xfer,
                    (unsigned long long)dbg.pacer_blocked, session->tcp_outlen,
                    session->tcp_outcap, session->tcp_paused,
                    (unsigned long long)session->tcp_pause_count,
                    (unsigned long long)session->tcp_resume_count,
                    vlink_conn_close_reason(session->conn));
}
