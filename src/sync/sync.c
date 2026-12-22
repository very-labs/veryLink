#include "vlink_sync.h"
#include <math.h>
#include <string.h>

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

/* ---- 1. Per-Packet ACK / Loss Notification ---- */

int vlink_sync_seq_more_recent(uint16_t a, uint16_t b) {
    /* Strict RFC 1982 half-space comparison (exact distance 32768 is incomparable, returns 0) */
    return ((a > b) && ((uint16_t)(a - b) < 32768u)) ||
           ((a < b) && ((uint16_t)(b - a) > 32768u));
}

void vlink_sync_ack_init(vlink_sync_ack *a, vlink_sync_ack_fn on_ack,
                         vlink_sync_loss_fn on_loss, void *cb_ctx) {
    if (!a) return;
    memset(a, 0, sizeof *a);
    a->on_ack = on_ack;
    a->on_loss = on_loss;
    a->cb_ctx = cb_ctx;
}

int vlink_sync_ack_write_hdr(vlink_sync_ack *a, uint64_t now_ms, uint64_t user_tag,
                             uint8_t out_hdr[VLINK_SYNC_ACK_HDR_LEN], uint16_t *out_seq) {
    if (!a || !out_hdr) return VLINK_SYNC_ERR;
    uint16_t seq = a->next_send_seq++;
    vlink_sync_sent_slot *slot = &a->sent[seq % VLINK_SYNC_ACK_WINDOW];
    int had_lost = slot->active;
    uint16_t lost_seq = slot->seq;
    uint64_t lost_tag = slot->user_tag;

    /* Commit new slot state BEFORE invoking on_loss so reentrant ARQ writes never get clobbered */
    a->has_sent = 1;
    slot->active = 1;
    slot->seq = seq;
    slot->sent_ms = now_ms;
    slot->user_tag = user_tag;

    out_hdr[0] = a->has_remote_seq ? VLINK_SYNC_HDR_HAS_ACK : 0u;
    put_be16(out_hdr + 1u, seq);
    put_be16(out_hdr + 3u, a->has_remote_seq ? a->remote_seq : 0u);
    put_be64(out_hdr + 5u, a->has_remote_seq ? a->remote_bits : 0ULL);
    if (out_seq) *out_seq = seq;

    if (had_lost) {
        a->total_lost++;
        if (a->on_loss) a->on_loss(a->cb_ctx, lost_seq, lost_tag);
    }
    return VLINK_SYNC_OK;
}

typedef struct ack_evt { uint16_t seq; uint64_t tag; uint32_t rtt; } ack_evt;
typedef struct loss_evt { uint16_t seq; uint64_t tag; } loss_evt;

static void collect_ack(vlink_sync_ack *a, uint16_t acked_seq, uint64_t now_ms,
                        ack_evt *evts, size_t *nevt, size_t cap) {
    vlink_sync_sent_slot *slot = &a->sent[acked_seq % VLINK_SYNC_ACK_WINDOW];
    if (!slot->active || slot->seq != acked_seq) return;
    uint32_t rtt = (now_ms >= slot->sent_ms)
        ? (uint32_t)((now_ms - slot->sent_ms > 0xffffffffULL) ? 0xffffffffULL : (now_ms - slot->sent_ms))
        : 0u;
    if (*nevt < cap) evts[(*nevt)++] = (ack_evt){.seq = acked_seq, .tag = slot->user_tag, .rtt = rtt};
    slot->active = 0;
    a->total_acked++;
}

int vlink_sync_ack_read_hdr(vlink_sync_ack *a, const uint8_t hdr[VLINK_SYNC_ACK_HDR_LEN],
                            uint64_t now_ms, uint16_t *out_remote_seq) {
    if (!a || !hdr) return VLINK_SYNC_ERR;
    uint8_t flags = hdr[0];
    uint16_t rseq = get_be16(hdr + 1u);
    uint16_t peer_ack = get_be16(hdr + 3u);
    uint64_t peer_bits = get_be64(hdr + 5u);

    int duplicate = 0, stale = 0;
    if (!a->has_remote_seq) {
        a->has_remote_seq = 1;
        a->remote_seq = rseq;
        a->remote_bits = 0ULL;
    } else if (rseq == a->remote_seq) {
        duplicate = 1;
    } else if (vlink_sync_seq_more_recent(rseq, a->remote_seq)) {
        uint16_t diff = (uint16_t)(rseq - a->remote_seq);
        if (diff <= 64u) {
            a->remote_bits = (diff == 64u) ? (1ULL << 63) : ((a->remote_bits << diff) | (1ULL << (diff - 1u)));
        } else {
            a->remote_bits = 0ULL;
        }
        a->remote_seq = rseq;
    } else {
        uint16_t diff = (uint16_t)(a->remote_seq - rseq);
        if (diff == 0u || diff > 64u) {
            duplicate = 1;
            stale = 1; /* Severely delayed packet: ignore its stale peer_ack/loss info */
        } else {
            uint64_t mask = 1ULL << (diff - 1u);
            if (a->remote_bits & mask) duplicate = 1;
            else a->remote_bits |= mask;
        }
    }

    ack_evt acks[65]; size_t nacks = 0;
    loss_evt losses[VLINK_SYNC_ACK_WINDOW]; size_t nlosses = 0;

    /* Only process ACKs when HAS_ACK is set, packet is not severely stale, and peer_ack
     * does not claim to acknowledge a sequence number we have never sent yet. */
    uint16_t last_sent = (uint16_t)(a->next_send_seq - 1u);
    int valid_peer_ack = a->has_sent && !vlink_sync_seq_more_recent(peer_ack, last_sent);
    if (!stale && valid_peer_ack && (flags & VLINK_SYNC_HDR_HAS_ACK)) {
        /* Notify oldest-to-newest so baseline-tracking callers never regress to an older seq */
        for (int i = 63; i >= 0; --i) {
            if (peer_bits & (1ULL << (unsigned)i)) {
                uint16_t s = (uint16_t)(peer_ack - 1u - (uint16_t)i);
                collect_ack(a, s, now_ms, acks, &nacks, 65u);
            }
        }
        collect_ack(a, peer_ack, now_ms, acks, &nacks, 65u);

        int advanced = !a->has_peer_ack || vlink_sync_seq_more_recent(peer_ack, a->highest_peer_ack);
        if (advanced) {
            a->has_peer_ack = 1;
            a->highest_peer_ack = peer_ack;
            for (size_t i = 0; i < VLINK_SYNC_ACK_WINDOW; ++i) {
                vlink_sync_sent_slot *slot = &a->sent[i];
                if (!slot->active) continue;
                if (vlink_sync_seq_more_recent(peer_ack, slot->seq)) {
                    uint16_t age = (uint16_t)(peer_ack - slot->seq);
                    if (age > 64u) {
                        losses[nlosses++] = (loss_evt){.seq = slot->seq, .tag = slot->user_tag};
                        slot->active = 0;
                        a->total_lost++;
                    }
                }
            }
        }
    }

    /* Fire callbacks AFTER all internal slot mutations finish (reentrancy-safe!) */
    for (size_t i = 0; i < nacks; ++i)
        if (a->on_ack) a->on_ack(a->cb_ctx, acks[i].seq, acks[i].tag, acks[i].rtt);
    for (size_t i = 0; i < nlosses; ++i)
        if (a->on_loss) a->on_loss(a->cb_ctx, losses[i].seq, losses[i].tag);

    if (out_remote_seq) *out_remote_seq = rseq;
    return duplicate ? 1 : 0;
}

void vlink_sync_ack_sweep_timeouts(vlink_sync_ack *a, uint64_t now_ms, uint64_t loss_timeout_ms) {
    if (!a || loss_timeout_ms == 0u) return;
    loss_evt losses[VLINK_SYNC_ACK_WINDOW];
    size_t nlosses = 0;
    for (size_t i = 0; i < VLINK_SYNC_ACK_WINDOW; ++i) {
        vlink_sync_sent_slot *slot = &a->sent[i];
        if (!slot->active) continue;
        if (now_ms >= slot->sent_ms && (now_ms - slot->sent_ms) >= loss_timeout_ms) {
            losses[nlosses++] = (loss_evt){.seq = slot->seq, .tag = slot->user_tag};
            slot->active = 0;
            a->total_lost++;
        }
    }
    for (size_t i = 0; i < nlosses; ++i)
        if (a->on_loss) a->on_loss(a->cb_ctx, losses[i].seq, losses[i].tag);
}

/* ---- 2. Clock Sync & Adaptive Jitter Buffer ---- */

void vlink_sync_clock_init(vlink_sync_clock *c) {
    if (!c) return;
    memset(c, 0, sizeof *c);
}

int vlink_sync_clock_sample(vlink_sync_clock *c, uint64_t client_send_ms,
                            uint64_t server_recv_ms, uint64_t client_recv_ms) {
    if (!c || client_recv_ms < client_send_ms) return VLINK_SYNC_ERR;
    uint64_t rtt64 = client_recv_ms - client_send_ms;
    if (rtt64 > 60000ULL) return VLINK_SYNC_ERR; /* Discard pathological >60s sample */
    double rtt = (double)rtt64;
    /* Compute signed difference in integer domain first to avoid 53-bit double precision loss on epoch ms */
    double est_offset = (server_recv_ms >= client_send_ms)
        ? ((double)(server_recv_ms - client_send_ms) - rtt * 0.5)
        : (-(double)(client_send_ms - server_recv_ms) - rtt * 0.5);

    if (!c->initialized) {
        c->initialized = 1;
        c->srtt_ms = rtt;
        c->jitter_ms = 0.0;
        c->offset_ms = est_offset;
    } else {
        double diff = fabs(rtt - (double)c->last_rtt_ms);
        c->jitter_ms += (diff - c->jitter_ms) * 0.0625; /* RFC 3550 1/16 EWMA */
        c->srtt_ms   += (rtt - c->srtt_ms) * 0.125;     /* RFC 6298 1/8 EWMA */
        c->offset_ms += (est_offset - c->offset_ms) * 0.125;
    }
    c->last_rtt_ms = (uint32_t)rtt64;
    c->samples++;
    return VLINK_SYNC_OK;
}

uint32_t vlink_sync_clock_target_delay_ms(const vlink_sync_clock *c, uint32_t min_ms, uint32_t max_ms) {
    if (min_ms > max_ms) { uint32_t t = min_ms; min_ms = max_ms; max_ms = t; }
    if (!c || !c->initialized) return min_ms;
    double target = c->srtt_ms * 0.5 + c->jitter_ms * 2.0;
    if (target < (double)min_ms) return min_ms;
    if (target > (double)max_ms) return max_ms;
    return (uint32_t)(target + 0.5);
}

/* ---- 3. Mobile Reconnect-Resume Event Replay Ring ---- */

void vlink_sync_replay_init(vlink_sync_replay_log *log) {
    if (!log) return;
    memset(log, 0, sizeof *log);
    log->next_event_id = 1ULL;
}

int vlink_sync_replay_push(vlink_sync_replay_log *log, uint8_t channel,
                           const uint8_t *body, size_t len, uint64_t *out_event_id) {
    if (!log || log->next_event_id == 0ULL || log->next_event_id == UINT64_MAX ||
        log->count > VLINK_SYNC_REPLAY_CAP || (len > 0 && !body) || len > VLINK_SYNC_REPLAY_MAX_BODY)
        return VLINK_SYNC_ERR;
    uint64_t id = log->next_event_id++;
    vlink_sync_event *ev = &log->ring[(id - 1ULL) % VLINK_SYNC_REPLAY_CAP];
    ev->event_id = id;
    ev->channel = channel;
    ev->len = (uint16_t)len;
    if (len > 0) memcpy(ev->body, body, len);
    if (log->count < VLINK_SYNC_REPLAY_CAP) log->count++;
    if (out_event_id) *out_event_id = id;
    return VLINK_SYNC_OK;
}

int vlink_sync_replay_since(const vlink_sync_replay_log *log, uint64_t last_seen_id,
                            vlink_sync_replay_cb cb, void *ctx) {
    if (!log || !cb || log->next_event_id == 0ULL || log->count > VLINK_SYNC_REPLAY_CAP ||
        log->count >= log->next_event_id) return VLINK_SYNC_ERR;
    uint64_t newest = log->next_event_id - 1ULL;
    if (last_seen_id > newest) return VLINK_SYNC_GAP_TOO_OLD; /* Peer claims future ID (server restarted) */
    if (log->count == 0 || last_seen_id == newest) return 0;

    uint64_t oldest = newest - (uint64_t)log->count + 1ULL;
    if (last_seen_id + 1ULL < oldest) return VLINK_SYNC_GAP_TOO_OLD; /* Client slept past ring window */

    int replayed = 0;
    for (uint64_t id = last_seen_id + 1ULL; id <= newest; ++id) {
        const vlink_sync_event *ev = &log->ring[(id - 1ULL) % VLINK_SYNC_REPLAY_CAP];
        if (ev->event_id != id) return VLINK_SYNC_GAP_TOO_OLD;
        if (cb(ctx, ev) != 0) return VLINK_SYNC_ERR;
        replayed++;
    }
    return replayed;
}

/* ---- 4. Keyed UNRELIABLE_LATEST Coalesce Table ---- */

void vlink_sync_latest_init(vlink_sync_latest *q) {
    if (!q) return;
    memset(q, 0, sizeof *q);
}

int vlink_sync_latest_put(vlink_sync_latest *q, uint8_t channel, uint64_t key,
                          const uint8_t *body, size_t len) {
    if (!q || (len > 0 && !body) || len > VLINK_SYNC_LATEST_MAX_BODY) return VLINK_SYNC_ERR;
    int free_idx = -1;
    for (size_t i = 0; i < VLINK_SYNC_LATEST_CAP; ++i) {
        vlink_sync_latest_slot *s = &q->slots[i];
        if (!s->dirty) {
            if (free_idx < 0) free_idx = (int)i;
            continue;
        }
        if (s->channel == channel && s->key == key) {
            s->len = (uint16_t)len;
            if (len > 0) memcpy(s->body, body, len);
            q->overwritten++;
            return VLINK_SYNC_OK;
        }
    }
    if (free_idx < 0) return VLINK_SYNC_ERR;
    vlink_sync_latest_slot *dst = &q->slots[free_idx];
    dst->dirty = 1;
    dst->channel = channel;
    dst->key = key;
    dst->len = (uint16_t)len;
    if (len > 0) memcpy(dst->body, body, len);
    return VLINK_SYNC_OK;
}

int vlink_sync_latest_pop(vlink_sync_latest *q, uint8_t *out_channel, uint64_t *out_key,
                          uint8_t *out_body, size_t cap, size_t *out_len) {
    if (!q || !out_body || !out_len) return VLINK_SYNC_ERR;
    for (size_t step = 0; step < VLINK_SYNC_LATEST_CAP; ++step) {
        size_t i = (q->pop_cursor + step) % VLINK_SYNC_LATEST_CAP;
        vlink_sync_latest_slot *s = &q->slots[i];
        if (!s->dirty) continue;
        if (s->len > cap) { *out_len = s->len; return VLINK_SYNC_ERR; }
        if (out_channel) *out_channel = s->channel;
        if (out_key) *out_key = s->key;
        if (s->len > 0) memcpy(out_body, s->body, s->len);
        *out_len = s->len;
        s->dirty = 0;
        q->pop_cursor = (i + 1u) % VLINK_SYNC_LATEST_CAP;
        return 1;
    }
    return 0;
}

int vlink_sync_encode_clock_ping(uint64_t client_send_ms, uint8_t out[8]) {
    if (!out) return VLINK_SYNC_ERR;
    put_be64(out, client_send_ms);
    return VLINK_SYNC_OK;
}

int vlink_sync_encode_clock_pong(uint64_t client_send_ms, uint64_t server_recv_ms, uint8_t out[16]) {
    if (!out) return VLINK_SYNC_ERR;
    put_be64(out, client_send_ms);
    put_be64(out + 8u, server_recv_ms);
    return VLINK_SYNC_OK;
}

int vlink_sync_encode_resume_req(uint64_t last_seen_event_id, uint8_t out[8]) {
    if (!out) return VLINK_SYNC_ERR;
    put_be64(out, last_seen_event_id);
    return VLINK_SYNC_OK;
}

/* ---- 5. Pluggable `vlink_ext` Handler ---- */

static int sync_ext_handler(void *raw, uint8_t msg_type, const uint8_t *payload, size_t len) {
    vlink_sync_ext_ctx *c = (vlink_sync_ext_ctx *)raw;
    if (!c || !payload) return -1;
    uint64_t tnow = c->now_ms_fn ? c->now_ms_fn(c->user_ctx) : 0ULL;

    if (msg_type == VLINK_SYNC_MSG_DATAGRAM) {
        if (!c->ack || len < VLINK_SYNC_ACK_HDR_LEN) return -1;
        uint16_t rseq = 0;
        int rc = vlink_sync_ack_read_hdr(c->ack, payload, tnow, &rseq);
        if (rc < 0) return -1;
        if (rc == 0 && c->on_datagram) {
            c->on_datagram(c->user_ctx, rseq, payload + VLINK_SYNC_ACK_HDR_LEN, len - VLINK_SYNC_ACK_HDR_LEN);
        }
        return 0;
    }
    if (msg_type == VLINK_SYNC_MSG_CLOCK_PING) {
        if (len != 8u) return -1;
        if (c->on_clock_ping) c->on_clock_ping(c->user_ctx, get_be64(payload));
        return 0;
    }
    if (msg_type == VLINK_SYNC_MSG_CLOCK_PONG) {
        if (!c->clock || !c->now_ms_fn || len != 16u) return -1;
        uint64_t t_send = get_be64(payload);
        uint64_t t_srv = get_be64(payload + 8u);
        if (c->awaiting_pong) {
            if (t_send != c->pending_ping_ms) return -1;
            c->awaiting_pong = 0;
        }
        return vlink_sync_clock_sample(c->clock, t_send, t_srv, tnow);
    }
    if (msg_type == VLINK_SYNC_MSG_RESUME_REQ) {
        if (len != 8u) return -1;
        uint64_t last_id = get_be64(payload);
        if (c->on_resume_req) c->on_resume_req(c->user_ctx, last_id);
        return 0;
    }
    return -1;
}

int vlink_sync_register(vlink_ext_registry *reg, vlink_sync_ext_ctx *ctx) {
    if (!reg || !ctx) return -1;
    return vlink_ext_register(reg, "sync.rt.v1", VLINK_SYNC_CAP_BIT,
                              VLINK_SYNC_MSG_MIN, VLINK_SYNC_MSG_MAX,
                              sync_ext_handler, ctx);
}
