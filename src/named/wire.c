#include "wire.h"
#include <vlink/service.h>
#include <string.h>

int vl_valid_name(const char *s) { return vlink_service_name_valid(s); }
int vl_valid_id(const char *id) { return vlink_service_key_valid(id); }

static void put(uint8_t *p, size_t n, uint64_t value) {
    while (n) { p[--n] = (uint8_t)value; value >>= 8; }
}
static uint64_t get(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    while (n--) v = (v << 8) | *p++;
    return v;
}

enum { NAME = 1, PEER = 2, ROUTE = 4, LEASE = 8, TTL = 16 };
static int fields(unsigned type) {
    switch (type) {
    case VL_REGISTER: return NAME;
    case VL_OPEN: return NAME | PEER;
    case VL_OFFER: return NAME | PEER | ROUTE;
    case VL_RENEW: case VL_UNREGISTER: return LEASE;
    case VL_LEASE: return LEASE | TTL;
    case VL_READY: case VL_REJECT: case VL_GO: case VL_CLOSE: case VL_CANCEL:
    case VL_ESTABLISHED: return ROUTE;
    case VL_BUSY: case VL_UNAVAILABLE: case VL_PROTOCOL: return 0;
    default: return -1;
    }
}

static int valid(const vl_msg *m, int mask) {
    return mask >= 0 && m->request &&
        (!(mask & NAME) || (memchr(m->name, 0, sizeof m->name) && vl_valid_name(m->name))) &&
        (!(mask & PEER) || vl_valid_id(m->peer)) &&
        (!(mask & ROUTE) || memcmp(m->route, (uint8_t[12]){0}, 12)) &&
        (!(mask & LEASE) || (m->lease && m->generation)) && (!(mask & TTL) || m->ttl);
}

size_t vl_encode(uint8_t dst[VL_FRAME_MAX], const vl_msg *m) {
    int mask = fields(m->type);
    if (!valid(m, mask)) return 0;
    dst[0] = 1;
    dst[1] = m->type;
    put(dst + 4, 8, m->request);
    uint8_t *p = dst + 12;
    if (mask & NAME) {
        size_t n = strlen(m->name);
        *p++ = (uint8_t)n;
        memcpy(p, m->name, n); p += n;
    }
    if (mask & PEER) { *p++ = 64; memcpy(p, m->peer, 64); p += 64; }
    if (mask & ROUTE) { memcpy(p, m->route, 12); p += 12; }
    if (mask & LEASE) { put(p, 8, m->lease); put(p + 8, 8, m->generation); p += 16; }
    if (mask & TTL) { put(p, 4, m->ttl); p += 4; }
    put(dst + 2, 2, (uint64_t)(p - dst - 12));
    return (size_t)(p - dst);
}

int vl_decode(vl_msg *out, const uint8_t *data, size_t len) {
    if (len < 12 || len > VL_FRAME_MAX || data[0] != 1 || get(data + 2, 2) != len - 12) return -1;
    vl_msg m = {.type = data[1], .request = get(data + 4, 8)};
    int mask = fields(m.type);
    if (mask < 0) return -1;
    const uint8_t *p = data + 12;
    size_t left = len - 12;
    if (mask & NAME) {
        if (!left || *p >= sizeof m.name || *p >= left) return -1;
        size_t n = *p++;
        if (memchr(p, 0, n)) return -1;
        memcpy(m.name, p, n); p += n; left -= n + 1;
    }
    if (mask & PEER) {
        if (left < 65 || *p++ != 64) return -1;
        memcpy(m.peer, p, 64); p += 64; left -= 65;
    }
    if (mask & ROUTE) {
        if (left < 12) return -1;
        memcpy(m.route, p, 12); p += 12; left -= 12;
    }
    if (mask & LEASE) {
        if (left < 16) return -1;
        m.lease = get(p, 8); m.generation = get(p + 8, 8); p += 16; left -= 16;
    }
    if (mask & TTL) {
        if (left < 4) return -1;
        m.ttl = (uint32_t)get(p, 4); left -= 4;
    }
    if (left || !valid(&m, mask)) return -1;
    *out = m;
    return 0;
}

/* Dedicated outer session: SDK relay messages are consumed internally. */
enum { NAMED_CONTROL = 0x65 };
int vl_send(vlink_session *s, const vl_msg *m) {
    uint8_t buf[VL_FRAME_MAX];
    size_t n = vl_encode(buf, m);
    if (!n) return -1;
    vlink_result rc = vlink_session_send_message_ex(s, NAMED_CONTROL, buf, n);
    return rc == VLINK_E_WOULD_BLOCK ? 1 : rc ? -1 : 0;
}

int vl_recv(vlink_session *s, vl_msg *m) {
    uint8_t buf[VL_FRAME_MAX];
    size_t n;
    uint8_t type;
    vlink_result rc = vlink_session_recv_message_ex(s, &type, buf, sizeof buf, &n);
    if (rc == VLINK_E_WOULD_BLOCK) return 1;
    return rc || type != NAMED_CONTROL ? -1 : vl_decode(m, buf, n);
}
