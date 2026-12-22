#ifndef VLINK_IDENTITY_PAIRING_H
#define VLINK_IDENTITY_PAIRING_H

#include <stddef.h>
#include <stdint.h>

/* QR / paste payload (docs/03 §5.2): PT2- + Crockford base32 of
 * ver(1) secret(32) pub(32) port(2) n(1) addrs(n*4) nameLen(1) name. */

#define VLINK_PAIRING_MAX_ADDRS 8

typedef struct vlink_pairing {
    uint8_t secret[32];
    uint8_t pub[32];
    uint16_t port;
    uint8_t naddrs;
    uint32_t addrs[VLINK_PAIRING_MAX_ADDRS];
    uint8_t ipv6[16]; /* PT4: zero or one IPv6 hint, never an interface index */
    int is_v6;
    char name[256];
    size_t name_len;
} vlink_pairing;

/* Writes PT2 (IPv4) or PT4 (IPv6). Returns 0 on success. */
int vlink_pairing_encode(const vlink_pairing *p, char *out, size_t cap);
/* Strict decode: prefix case-insensitive, no separators, exact length. */
int vlink_pairing_decode(const char *text, vlink_pairing *out);

/* PT3: address-independent identity invitation for established streams. */
int pairing_stream_encode(const vlink_pairing *p, char *out, size_t cap);
int pairing_stream_decode(const char *text, vlink_pairing *out);

#endif
