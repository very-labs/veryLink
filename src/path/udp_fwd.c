#include "vlink_udp_fwd.h"
#include "vlink_ext.h"
#include <string.h>

static void put16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint16_t get16be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

void vlink_udpfwd_init(vlink_udpfwd *u, vlink_udpfwd_deliver_fn on_deliver, void *user_ctx) {
    if (!u) return;
    memset(u, 0, sizeof *u);
    u->idle_ttl_ms = 60000ULL;
    u->next_flow_id = 1u;
    u->on_deliver = on_deliver;
    u->user_ctx = user_ctx;
}

int vlink_udpfwd_allow_range(vlink_udpfwd *u, uint16_t port_min, uint16_t port_max) {
    if (!u || port_min == 0u || port_max < port_min) return -1;
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_RULES; ++i) {
        if (u->rules[i].used && u->rules[i].port_min == port_min && u->rules[i].port_max == port_max)
            return 0;
    }
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_RULES; ++i) {
        if (!u->rules[i].used) {
            u->rules[i].used = 1;
            u->rules[i].port_min = port_min;
            u->rules[i].port_max = port_max;
            return 0;
        }
    }
    return -1;
}

int vlink_udpfwd_allow_port(vlink_udpfwd *u, uint16_t port) {
    return vlink_udpfwd_allow_range(u, port, port);
}

int vlink_udpfwd_port_allowed(const vlink_udpfwd *u, uint16_t port) {
    if (!u || port == 0u) return 0;
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_RULES; ++i) {
        if (u->rules[i].used && port >= u->rules[i].port_min && port <= u->rules[i].port_max)
            return 1;
    }
    return 0;
}

int vlink_udpfwd_encode(uint16_t flow_id, uint16_t target_port, uint8_t flags, uint8_t dscp,
                        const uint8_t *payload, size_t payload_len,
                        uint8_t *out, size_t out_cap) {
    if (!out || flow_id == 0u || target_port == 0u) return -1;
    if ((flags & (uint8_t)~VLINK_UDPFWD_FLAG_REPLY) != 0u || (dscp & 0xc0u) != 0u) return -1;
    if (payload_len > VLINK_UDPFWD_MAX_PAYLOAD) return -1;
    if (payload_len > 0 && !payload) return -1;
    if (out_cap < VLINK_UDPFWD_HDR_LEN + payload_len) return -1;
    out[0] = (uint8_t)(VLINK_UDPFWD_FLAG_V1 | flags);
    put16be(out + 1, flow_id);
    put16be(out + 3, target_port);
    out[5] = dscp;
    if (payload_len > 0) memcpy(out + VLINK_UDPFWD_HDR_LEN, payload, payload_len);
    return (int)(VLINK_UDPFWD_HDR_LEN + payload_len);
}

int vlink_udpfwd_decode(const uint8_t *wire, size_t wire_len,
                        uint16_t *out_flow_id, uint16_t *out_target_port,
                        uint8_t *out_flags, uint8_t *out_dscp,
                        const uint8_t **out_payload, size_t *out_payload_len) {
    if (!wire || wire_len < VLINK_UDPFWD_HDR_LEN) return -1;
    if ((wire[0] & 0xf0u) != VLINK_UDPFWD_FLAG_V1) return -1;
    if ((wire[0] & 0x0eu) != 0u || (wire[5] & 0xc0u) != 0u) return -1; /* Reject reserved bits */
    uint16_t fid = get16be(wire + 1);
    uint16_t port = get16be(wire + 3);
    size_t plen = wire_len - VLINK_UDPFWD_HDR_LEN;
    if (fid == 0u || port == 0u || plen > VLINK_UDPFWD_MAX_PAYLOAD) return -1;
    if (out_flow_id) *out_flow_id = fid;
    if (out_target_port) *out_target_port = port;
    if (out_flags) *out_flags = (uint8_t)(wire[0] & 0x01u);
    if (out_dscp) *out_dscp = wire[5];
    if (out_payload) *out_payload = wire + VLINK_UDPFWD_HDR_LEN;
    if (out_payload_len) *out_payload_len = plen;
    return 0;
}

void vlink_udpfwd_sweep(vlink_udpfwd *u, uint64_t now_ms) {
    if (!u) return;
    uint64_t ttl = u->idle_ttl_ms ? u->idle_ttl_ms : 60000ULL;
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
        if (u->flows[i].used && now_ms >= u->flows[i].last_seen_ms &&
            (now_ms - u->flows[i].last_seen_ms) >= ttl) {
            memset(&u->flows[i], 0, sizeof u->flows[i]);
        }
    }
}

int vlink_udpfwd_bind_flow(vlink_udpfwd *u, const uint8_t *client_tag, size_t tag_len,
                           uint16_t target_port, uint64_t now_ms, uint16_t *out_flow_id) {
    if (!u || !client_tag || tag_len == 0 || tag_len > 16 || !out_flow_id) return -1;
    if (!vlink_udpfwd_port_allowed(u, target_port)) return -1;
    vlink_udpfwd_sweep(u, now_ms);

    int free_idx = -1, oldest_idx = -1;
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
        if (u->flows[i].used) {
            if (u->flows[i].target_port == target_port &&
                u->flows[i].client_tag_len == (uint8_t)tag_len &&
                memcmp(u->flows[i].client_tag, client_tag, tag_len) == 0) {
                u->flows[i].last_seen_ms = now_ms;
                *out_flow_id = u->flows[i].flow_id;
                return 0;
            }
            if (oldest_idx < 0 || u->flows[i].last_seen_ms < u->flows[oldest_idx].last_seen_ms)
                oldest_idx = (int)i;
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }

    int slot = (free_idx >= 0) ? free_idx : oldest_idx;
    if (slot < 0) return -1;
    /* Allocate collision-free non-zero flow_id */
    uint16_t fid = 0;
    for (uint32_t tries = 0; tries < 65535u; ++tries) {
        uint16_t cand = u->next_flow_id++;
        if (u->next_flow_id == 0u) u->next_flow_id = 1u;
        if (cand == 0u) continue;
        if (!vlink_udpfwd_lookup_flow(u, cand)) { fid = cand; break; }
    }
    if (fid == 0u) return -1;

    memset(&u->flows[slot], 0, sizeof u->flows[slot]);
    u->flows[slot].used = 1;
    u->flows[slot].flow_id = fid;
    u->flows[slot].target_port = target_port;
    u->flows[slot].last_seen_ms = now_ms;
    u->flows[slot].client_tag_len = (uint8_t)tag_len;
    memcpy(u->flows[slot].client_tag, client_tag, tag_len);
    *out_flow_id = fid;
    return 0;
}

const vlink_udpfwd_flow *vlink_udpfwd_lookup_flow(const vlink_udpfwd *u, uint16_t flow_id) {
    if (!u || flow_id == 0u) return NULL;
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
        if (u->flows[i].used && u->flows[i].flow_id == flow_id) return &u->flows[i];
    }
    return NULL;
}

static int udpfwd_ext_handler(void *ctx, uint8_t msg_type, const uint8_t *payload, size_t len) {
    vlink_udpfwd *u = (vlink_udpfwd *)ctx;
    if (!u || !payload) return -1;
    if (msg_type == VLINK_UDPFWD_MSG_CLOSE) {
        /* Versioned 5B close frame: [V1 1B][flow_id 2B BE][target_port 2B BE] */
        if (len != 5u || payload[0] != VLINK_UDPFWD_FLAG_V1) return -1;
        uint16_t fid = get16be(payload + 1);
        uint16_t port = get16be(payload + 3);
        if (fid == 0u || port == 0u) return -1;
        for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
            if (u->flows[i].used && u->flows[i].flow_id == fid && u->flows[i].target_port == port) {
                memset(&u->flows[i], 0, sizeof u->flows[i]);
                return 0;
            }
        }
        return -1;
    }
    if (msg_type != VLINK_UDPFWD_MSG_DATA) return -1;
    uint16_t fid = 0, port = 0;
    uint8_t flags = 0, dscp = 0;
    const uint8_t *data = NULL;
    size_t dlen = 0;
    if (vlink_udpfwd_decode(payload, len, &fid, &port, &flags, &dscp, &data, &dlen) != 0)
        return -1;
    if (!vlink_udpfwd_port_allowed(u, port)) {
        u->rx_denied++;
        return -1;
    }
    /* For REPLY frames, strictly verify active flow_id exists AND matches target_port (blocks cross-flow injection!) */
    if (flags & VLINK_UDPFWD_FLAG_REPLY) {
        const vlink_udpfwd_flow *f = vlink_udpfwd_lookup_flow(u, fid);
        if (!f || f->target_port != port) {
            u->rx_denied++;
            return -1;
        }
    }
    u->rx_forwarded++;
    if (u->on_deliver) u->on_deliver(u->user_ctx, fid, port, flags, dscp, data, dlen);
    return 0;
}

int vlink_udpfwd_register(struct vlink_ext_registry *reg, vlink_udpfwd *u) {
    if (!reg || !u) return -1;
    return vlink_ext_register(reg, "udp_fwd", VLINK_UDPFWD_CAP_BIT,
                              VLINK_UDPFWD_MSG_MIN, VLINK_UDPFWD_MSG_MAX,
                              udpfwd_ext_handler, u);
}
