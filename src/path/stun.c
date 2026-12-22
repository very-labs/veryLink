#include "path/stun.h"

#include <string.h>

#define STUN_MAGIC 0x2112A442u
#define STUN_BIND_REQUEST 0x0001
#define STUN_BIND_SUCCESS 0x0101
#define STUN_ATTR_XOR_MAPPED 0x0020

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

size_t vlink_stun_build_request(uint8_t *buf, size_t cap, const uint8_t txid[VLINK_STUN_TXID]) {
    if (!buf || !txid || cap < 20) return 0;
    put16(buf, STUN_BIND_REQUEST);
    put16(buf + 2, 0); /* length */
    put32(buf + 4, STUN_MAGIC);
    memcpy(buf + 8, txid, VLINK_STUN_TXID);
    return 20;
}

/* RFC 8489: the mask is the on-wire cookie followed by the transaction ID. */
static void xor_address(uint8_t *out, const uint8_t *in, const uint8_t *header, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = in[i] ^ header[4 + i];
}

size_t vlink_stun_build_endpoint(uint8_t *buf, size_t cap, const uint8_t txid[VLINK_STUN_TXID],
                                 const vlink_endpoint *mapped) {
    if (!buf || !txid || !mapped || mapped->scope_id) return 0;
    if (mapped->family != VLINK_IPV4 && mapped->family != VLINK_IPV6) return 0;
    size_t n = mapped->family == VLINK_IPV4 ? 4 : 16;
    if (cap < 28 + n) return 0;
    put16(buf, STUN_BIND_SUCCESS);
    put16(buf + 2, (uint16_t)(8 + n));
    put32(buf + 4, STUN_MAGIC);
    memcpy(buf + 8, txid, VLINK_STUN_TXID);
    put16(buf + 20, STUN_ATTR_XOR_MAPPED);
    put16(buf + 22, (uint16_t)(4 + n));
    buf[24] = 0;
    buf[25] = n == 4 ? 1 : 2;
    put16(buf + 26, (uint16_t)(mapped->port ^ (STUN_MAGIC >> 16)));
    xor_address(buf + 28, mapped->address, buf, n);
    return 28 + n;
}

int vlink_stun_parse_endpoint(const uint8_t *buf, size_t len, const uint8_t txid[VLINK_STUN_TXID],
                              vlink_endpoint *mapped) {
    if (!buf || !txid || len < 20 || (len & 3) || get16(buf + 2) != len - 20 ||
        get16(buf) != STUN_BIND_SUCCESS || get32(buf + 4) != STUN_MAGIC ||
        memcmp(buf + 8, txid, VLINK_STUN_TXID)) return -1;
    vlink_endpoint result = {0};
    for (size_t pos = 20; pos < len;) {
        uint16_t type = get16(buf + pos);
        size_t size = get16(buf + pos + 2);
        size_t padded = (size + 3) & ~(size_t)3;
        pos += 4;
        if (padded > len - pos) return -1;
        if (type == STUN_ATTR_XOR_MAPPED && !result.family) {
            if (size < 4) return -1;
            if (buf[pos + 1] == 1 && size == 8) result.family = VLINK_IPV4;
            else if (buf[pos + 1] == 2 && size == 20) result.family = VLINK_IPV6;
            else return -1;
            result.port = (uint16_t)(get16(buf + pos + 2) ^ (STUN_MAGIC >> 16));
            size_t alen = (result.family == VLINK_IPV4) ? 4u : 16u;
            xor_address(result.address, buf + pos + 4, buf, alen);
        }
        pos += padded;
    }
    if (!result.family) return -1;
    if (mapped) *mapped = result;
    return 0;
}

size_t vlink_stun_build_response(uint8_t *buf, size_t cap, const uint8_t txid[VLINK_STUN_TXID],
                                 const struct sockaddr_in *mapped) {
    if (!mapped) return 0;
    vlink_endpoint ep = {.family = VLINK_IPV4, .port = ntohs(mapped->sin_port)};
    memcpy(ep.address, &mapped->sin_addr, 4);
    return vlink_stun_build_endpoint(buf, cap, txid, &ep);
}

int vlink_stun_parse_response(const uint8_t *buf, size_t len, const uint8_t txid[VLINK_STUN_TXID],
                              struct sockaddr_in *mapped) {
    vlink_endpoint ep;
    if (vlink_stun_parse_endpoint(buf, len, txid, &ep) || ep.family != VLINK_IPV4) return -1;
    if (mapped) {
        memset(mapped, 0, sizeof *mapped);
        mapped->sin_family = AF_INET;
        mapped->sin_port = htons(ep.port);
        memcpy(&mapped->sin_addr, ep.address, 4);
    }
    return 0;
}

int vlink_endpoint_is_fake_ip(const vlink_endpoint *ep) {
    if (!ep) return 0;
    if (ep->family == VLINK_IPV4) {
        return ep->address[0] == 198 && (ep->address[1] == 18 || ep->address[1] == 19);
    }
    if (ep->family == VLINK_IPV6) {
        static const uint8_t v4mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(ep->address, v4mapped, 12) == 0) {
            return ep->address[12] == 198 && (ep->address[13] == 18 || ep->address[13] == 19);
        }
    }
    return 0;
}

static int endpoint_same(const vlink_endpoint *a, const vlink_endpoint *b) {
    if (a->family != b->family || a->port != b->port) return 0;
    size_t n = a->family == VLINK_IPV4 ? 4 : 16;
    return memcmp(a->address, b->address, n) == 0;
}

void vlink_stun_race_init(vlink_stun_race *race) {
    if (!race) return;
    memset(race, 0, sizeof *race);
    race->winner = -1;
}

int vlink_stun_race_add(vlink_stun_race *race, const uint8_t txid[VLINK_STUN_TXID]) {
    if (!race || !txid || race->count >= VLINK_STUN_RACE_MAX) return -1;
    int idx = race->count++;
    race->slots[idx].used = 1;
    memcpy(race->slots[idx].txid, txid, VLINK_STUN_TXID);
    return idx;
}

int vlink_stun_race_on_reply(vlink_stun_race *race, const uint8_t *buf, size_t len,
                             vlink_endpoint *winner_out) {
    if (!race || !buf || len < 20) return -1;
    for (int i = 0; i < race->count; ++i) {
        vlink_stun_race_slot *s = &race->slots[i];
        if (!s->used || s->responded) continue;
        vlink_endpoint ep;
        if (vlink_stun_parse_endpoint(buf, len, s->txid, &ep) != 0) continue;
        s->responded = 1;
        if (vlink_endpoint_is_fake_ip(&ep)) {
            s->fake_ip_rejected = 1;
            race->fake_ip_seen = 1;
            return -2;
        }
        s->mapped = ep;
        race->valid_responses += 1;
        if (race->winner < 0) {
            race->winner = i;
        } else if (!endpoint_same(&race->slots[race->winner].mapped, &ep)) {
            race->symmetric_nat = 1;
        }
        if (winner_out) *winner_out = race->slots[race->winner].mapped;
        return i;
    }
    return -1;
}
