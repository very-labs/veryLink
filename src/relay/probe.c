#include "vlink_relay/probe.h"
#include "vlink/path/stun.h"

#include <string.h>

static const uint8_t kMagic[4] = {'V', 'L', 'R', 'P'};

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

int vlink_relay_probe_is_packet(const uint8_t *buf, size_t len) {
    return (buf && len >= 28 && memcmp(buf, kMagic, 4) == 0 && buf[4] == VLINK_RELAY_PROBE_VER) ? 1 : 0;
}

size_t vlink_relay_probe_build_req(uint8_t *buf, size_t cap,
                                   const uint8_t txid[VLINK_RELAY_PROBE_TXID],
                                   uint64_t client_ts_ms, uint16_t flags) {
    if (!buf || !txid || cap < 28) return 0;
    memcpy(buf, kMagic, 4);
    buf[4] = VLINK_RELAY_PROBE_VER;
    buf[5] = (uint8_t)VLINK_RPROBE_REQ;
    put16(buf + 6, flags);
    memcpy(buf + 8, txid, VLINK_RELAY_PROBE_TXID);
    put64(buf + 20, client_ts_ms);
    return 28;
}

int vlink_relay_probe_parse_req(const uint8_t *buf, size_t len, vlink_rprobe_req *out) {
    if (!vlink_relay_probe_is_packet(buf, len) || len != 28 || buf[5] != (uint8_t)VLINK_RPROBE_REQ)
        return -1;
    if (out) {
        out->flags = get16(buf + 6);
        memcpy(out->txid, buf + 8, VLINK_RELAY_PROBE_TXID);
        out->client_ts_ms = get64(buf + 20);
    }
    return 0;
}

size_t vlink_relay_probe_build_resp(uint8_t *buf, size_t cap,
                                    const vlink_rprobe_req *req,
                                    const vlink_endpoint *observed,
                                    uint8_t load_pct, uint16_t queue_depth) {
    if (!buf || !req || !observed || observed->port == 0) return 0;
    size_t addr_len = 0;
    uint8_t fam_wire = 0;
    if (observed->family == VLINK_IPV4) {
        addr_len = 4;
        fam_wire = 4;
    } else if (observed->family == VLINK_IPV6) {
        addr_len = 16;
        fam_wire = 6;
    } else {
        return 0;
    }
    size_t total = 28 + 1 + 2 + addr_len + 1 + 2;  /* 38 (v4) or 50 (v6) */
    if (cap < total) return 0;

    memcpy(buf, kMagic, 4);
    buf[4] = VLINK_RELAY_PROBE_VER;
    buf[5] = (uint8_t)VLINK_RPROBE_RESP;
    put16(buf + 6, req->flags);
    memcpy(buf + 8, req->txid, VLINK_RELAY_PROBE_TXID);
    put64(buf + 20, req->client_ts_ms);
    buf[28] = fam_wire;
    put16(buf + 29, observed->port);
    memcpy(buf + 31, observed->address, addr_len);
    size_t tail = 31 + addr_len;
    buf[tail] = load_pct > 100 ? 100 : load_pct;
    put16(buf + tail + 1, queue_depth);
    return total;
}

int vlink_relay_probe_parse_resp(const uint8_t *buf, size_t len,
                                 const uint8_t expected_txid[VLINK_RELAY_PROBE_TXID],
                                 vlink_rprobe_resp *out) {
    if (!vlink_relay_probe_is_packet(buf, len) || buf[5] != (uint8_t)VLINK_RPROBE_RESP || len < 38)
        return -1;
    if (expected_txid && memcmp(buf + 8, expected_txid, VLINK_RELAY_PROBE_TXID) != 0)
        return -1;

    uint8_t fam_wire = buf[28];
    size_t addr_len = (fam_wire == 4) ? 4 : (fam_wire == 6 ? 16 : 0);
    if (!addr_len || len != 34 + addr_len) return -1;

    vlink_rprobe_resp r;
    memset(&r, 0, sizeof r);
    r.flags = get16(buf + 6);
    memcpy(r.txid, buf + 8, VLINK_RELAY_PROBE_TXID);
    r.client_ts_ms = get64(buf + 20);
    r.observed.family = (fam_wire == 4) ? VLINK_IPV4 : VLINK_IPV6;
    r.observed.port = get16(buf + 29);
    if (r.observed.port == 0) return -1;
    memcpy(r.observed.address, buf + 31, addr_len);
    size_t tail = 31 + addr_len;
    r.load_pct = buf[tail] > 100 ? 100 : buf[tail];
    r.queue_depth = get16(buf + tail + 1);
    r.fake_ip = vlink_endpoint_is_fake_ip(&r.observed);

    if (out) *out = r;
    return 0;
}

uint32_t vlink_relay_probe_score(uint32_t rtt_ms, uint8_t load_pct,
                                 uint16_t queue_depth, int fake_ip) {
    if (fake_ip) return UINT32_MAX;
    uint32_t load_pen = (uint32_t)(load_pct > 100 ? 100 : load_pct) * 2u;
    uint32_t q_pen = (uint32_t)queue_depth * 5u;
    uint64_t total = (uint64_t)rtt_ms + load_pen + q_pen;
    return total >= UINT32_MAX ? UINT32_MAX - 1u : (uint32_t)total;
}
