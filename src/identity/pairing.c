#include "identity/pairing.h"

#include <string.h>

#include "identity/base32.h"

#define PAIRING_PREFIX "PT2-"
#define PAYLOAD_MAX 400

static int valid_hint(const uint8_t ip[16]) {
    static const uint8_t zero[16] = {0};
    return memcmp(ip, zero, 16) && ip[0] != 0xff &&
           !(ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) &&
           !(ip[10] == 0xff && ip[11] == 0xff && !memcmp(ip, zero, 10));
}

static int encode(const vlink_pairing *p, char *out, size_t cap, int stream) {
    uint8_t buf[PAYLOAD_MAX];
    size_t n = 0;
    size_t pos;
    size_t b32;

    if (stream && (p->port || p->naddrs || p->is_v6)) return -1;
    if (!stream && !p->port) return -1;
    if (p->is_v6 && (p->naddrs > 1 || (p->naddrs && !valid_hint(p->ipv6)))) return -1;
    if (!stream && !p->is_v6 && (!p->naddrs || p->naddrs > VLINK_PAIRING_MAX_ADDRS)) return -1;
    if (p->name_len > 255) return -1;

    buf[n++] = stream ? 3 : p->is_v6 ? 4 : 2;
    memcpy(buf + n, p->secret, 32);
    n += 32;
    memcpy(buf + n, p->pub, 32);
    n += 32;
    buf[n++] = (uint8_t)(p->port >> 8);
    buf[n++] = (uint8_t)(p->port & 0xff);
    buf[n++] = p->naddrs;
    for (pos = 0; pos < p->naddrs; pos++) {
        if (p->is_v6) {
            memcpy(buf + n, p->ipv6, 16);
            n += 16;
            break;
        }
        buf[n++] = (uint8_t)(p->addrs[pos] >> 24);
        buf[n++] = (uint8_t)(p->addrs[pos] >> 16);
        buf[n++] = (uint8_t)(p->addrs[pos] >> 8);
        buf[n++] = (uint8_t)(p->addrs[pos] & 0xff);
    }
    buf[n++] = (uint8_t)p->name_len;
    memcpy(buf + n, p->name, p->name_len);
    n += p->name_len;

    if (cap < 5) return -1;
    memcpy(out, stream ? "PT3-" : p->is_v6 ? "PT4-" : PAIRING_PREFIX, 4);
    b32 = vlink_base32_encode(buf, n, out + 4, cap - 4);
    if (b32 == 0) return -1;
    out[4 + b32] = 0;
    return 0;
}

static int decode(const char *text, vlink_pairing *out, int stream) {
    uint8_t buf[PAYLOAD_MAX];
    size_t len = 0;
    size_t pos = 0;
    size_t i;

    if (!text) return -1;
    if (strlen(text) < 5) return -1;
    int v6 = !stream && text[2] == '4';
    for (i = 0; i < 4; i++) {
        char a = text[i];
        char b = (stream ? "PT3-" : v6 ? "PT4-" : PAIRING_PREFIX)[i];
        if (a >= 'a' && a <= 'z') a = (char)(a - 'a' + 'A');
        if (a != b) return -1;
    }
    if (vlink_base32_decode(text + 4, strlen(text + 4), buf, sizeof buf, &len, 0) != 0) return -1;
    if (len < 1 + 32 + 32 + 2 + 1 + 1) return -1;
    if (buf[pos++] != (stream ? 3 : v6 ? 4 : 2)) return -1;

    memset(out, 0, sizeof *out);
    memcpy(out->secret, buf + pos, 32);
    pos += 32;
    memcpy(out->pub, buf + pos, 32);
    pos += 32;
    out->port = (uint16_t)(((uint16_t)buf[pos] << 8) | buf[pos + 1]);
    pos += 2;
    out->naddrs = buf[pos++];
    if (stream && (out->port || out->naddrs)) return -1;
    out->is_v6 = v6;
    if (!stream && !out->port) return -1;
    if (v6 && out->naddrs > 1) return -1;
    if (!stream && !v6 && (!out->naddrs || out->naddrs > VLINK_PAIRING_MAX_ADDRS)) return -1;
    if (len - pos < (size_t)out->naddrs * (v6 ? 16 : 4) + 1) return -1;
    for (i = 0; i < out->naddrs; i++) {
        if (v6) {
            if (!valid_hint(buf + pos)) return -1;
            memcpy(out->ipv6, buf + pos, 16);
            pos += 16;
            break;
        }
        out->addrs[i] = ((uint32_t)buf[pos] << 24) | ((uint32_t)buf[pos + 1] << 16) |
                        ((uint32_t)buf[pos + 2] << 8) | buf[pos + 3];
        pos += 4;
    }
    out->name_len = buf[pos++];
    if (len - pos != out->name_len) return -1;
    if (out->name_len > 255) return -1;
    memcpy(out->name, buf + pos, out->name_len);
    out->name[out->name_len] = 0;
    return 0;
}

int vlink_pairing_encode(const vlink_pairing *p, char *out, size_t cap) { return encode(p, out, cap, 0); }
int vlink_pairing_decode(const char *text, vlink_pairing *out) { return decode(text, out, 0); }
int pairing_stream_encode(const vlink_pairing *p, char *out, size_t cap) { return encode(p, out, cap, 1); }
int pairing_stream_decode(const char *text, vlink_pairing *out) {
    return decode(text, out, 1) && decode(text, out, 0) ? -1 : 0;
}
