#include "vlink_relay/punch.h"
#include "vlink/path/policy.h"
#include "vlink/path/stun.h"

#include <string.h>

static const uint8_t kMagic[4] = {'V', 'L', 'P', 'C'};

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - i * 8));
}

static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

int vlink_rpunch_is_packet(const uint8_t *buf, size_t len) {
    return (buf && len >= 16 && memcmp(buf, kMagic, 4) == 0 && buf[4] == VLINK_RPUNCH_VER) ? 1 : 0;
}

size_t vlink_rpunch_build(uint8_t *buf, size_t cap, const vlink_rpunch_msg *msg) {
    if (!buf || !msg || cap < 16) return 0;
    if (msg->type < VLINK_RPUNCH_OFFER || msg->type > VLINK_RPUNCH_RESUME) return 0;

    memcpy(buf, kMagic, 4);
    buf[4] = VLINK_RPUNCH_VER;
    buf[5] = msg->type;
    put16(buf + 6, msg->flags);
    put64(buf + 8, msg->session_tag);
    size_t pos = 16;

    if (msg->type == VLINK_RPUNCH_RESUME) {
        return pos;
    }
    if (msg->type == VLINK_RPUNCH_STANDBY) {
        if (cap < pos + 2) return 0;
        put16(buf + pos, msg->keepalive_sec ? msg->keepalive_sec : 30u);
        return pos + 2;
    }
    if (msg->type == VLINK_RPUNCH_SYNC) {
        if (cap < pos + 4) return 0;
        put16(buf + pos, msg->start_after_ms);
        put16(buf + pos + 2, msg->window_ms ? msg->window_ms : 5000u);
        pos += 4;
    }

    /* OFFER and SYNC carry candidate list (filtering Fake-IPs) */
    if (cap < pos + 1) return 0;
    size_t count_pos = pos++;
    uint8_t written = 0;
    int limit = msg->cand_count;
    if (limit < 0) limit = 0;
    if (limit > VLINK_RPUNCH_MAX_CAND) limit = VLINK_RPUNCH_MAX_CAND;

    for (int i = 0; i < limit; ++i) {
        const vlink_rpunch_cand *c = &msg->cands[i];
        if (c->endpoint.port == 0 || vlink_endpoint_is_fake_ip(&c->endpoint)) continue;
        size_t alen = (c->endpoint.family == VLINK_IPV4) ? 4 :
                      (c->endpoint.family == VLINK_IPV6 ? 16 : 0);
        if (!alen) continue;
        if (cap < pos + 4 + alen) return 0;
        buf[pos] = c->kind;
        buf[pos + 1] = (uint8_t)(alen == 4 ? 4 : 6);
        put16(buf + pos + 2, c->endpoint.port);
        memcpy(buf + pos + 4, c->endpoint.address, alen);
        pos += 4 + alen;
        written++;
    }
    buf[count_pos] = written;
    return pos;
}

int vlink_rpunch_parse(const uint8_t *buf, size_t len, vlink_rpunch_msg *out) {
    if (!vlink_rpunch_is_packet(buf, len)) return -1;
    uint8_t type = buf[5];
    if (type < VLINK_RPUNCH_OFFER || type > VLINK_RPUNCH_RESUME) return -1;

    vlink_rpunch_msg m;
    memset(&m, 0, sizeof m);
    m.type = type;
    m.flags = get16(buf + 6);
    m.session_tag = get64(buf + 8);
    size_t pos = 16;

    if (type == VLINK_RPUNCH_RESUME) {
        if (len != 16) return -1;
        if (out) *out = m;
        return 0;
    }
    if (type == VLINK_RPUNCH_STANDBY) {
        if (len != 18) return -1;
        m.keepalive_sec = get16(buf + pos);
        if (out) *out = m;
        return 0;
    }
    if (type == VLINK_RPUNCH_SYNC) {
        if (len < pos + 5) return -1;
        m.start_after_ms = get16(buf + pos);
        m.window_ms = get16(buf + pos + 2);
        pos += 4;
    } else {
        if (len < pos + 1) return -1;
    }

    uint8_t n = buf[pos++];
    if (n > VLINK_RPUNCH_MAX_CAND) return -1;
    for (uint8_t i = 0; i < n; ++i) {
        if (len < pos + 4) return -1;
        uint8_t kind = buf[pos];
        uint8_t fw = buf[pos + 1];
        uint16_t port = get16(buf + pos + 2);
        size_t alen = (fw == 4) ? 4 : (fw == 6 ? 16 : 0);
        if (!alen || port == 0 || kind >= VLINK_PATH_KIND_COUNT || len < pos + 4 + alen) return -1;

        vlink_endpoint ep;
        memset(&ep, 0, sizeof ep);
        ep.family = (fw == 4) ? VLINK_IPV4 : VLINK_IPV6;
        ep.port = port;
        memcpy(ep.address, buf + pos + 4, alen);
        pos += 4 + alen;

        if (vlink_endpoint_is_fake_ip(&ep)) {
            m.fake_ip_dropped++;
            continue;
        }
        m.cands[m.cand_count].kind = kind;
        m.cands[m.cand_count].endpoint = ep;
        m.cand_count++;
    }
    if (pos != len) return -1;
    if (out) *out = m;
    return 0;
}

void vlink_relay_standby_init(vlink_relay_standby *s, uint64_t now_ms, uint64_t expiry_ms) {
    if (!s) return;
    memset(s, 0, sizeof *s);
    s->state = VLINK_RSTATE_ACTIVE;
    s->last_seen_ms = now_ms;
    s->keepalive_ms = 30000u;
    s->expiry_ms = expiry_ms ? expiry_ms : 120000u;
}

void vlink_relay_standby_enter(vlink_relay_standby *s, uint64_t now_ms, uint16_t keepalive_sec) {
    if (!s || s->state == VLINK_RSTATE_EXPIRED) return;
    s->state = VLINK_RSTATE_STANDBY;
    s->last_seen_ms = now_ms;
    s->keepalive_ms = (uint64_t)(keepalive_sec ? keepalive_sec : 30u) * 1000u;
    s->standby_transitions++;
}

void vlink_relay_standby_keepalive(vlink_relay_standby *s, uint64_t now_ms) {
    if (!s || s->state == VLINK_RSTATE_EXPIRED) return;
    s->last_seen_ms = now_ms;
}

int vlink_relay_standby_resume(vlink_relay_standby *s, uint64_t now_ms) {
    if (!s || s->state == VLINK_RSTATE_EXPIRED) return -1;
    s->state = VLINK_RSTATE_ACTIVE;
    s->last_seen_ms = now_ms;
    s->resume_transitions++;
    return 0;
}

int vlink_relay_standby_step(vlink_relay_standby *s, uint64_t now_ms) {
    if (!s) return VLINK_RSTATE_EXPIRED;
    if (s->state != VLINK_RSTATE_EXPIRED && now_ms >= s->last_seen_ms &&
        (now_ms - s->last_seen_ms) >= s->expiry_ms) {
        s->state = VLINK_RSTATE_EXPIRED;
    }
    return s->state;
}
