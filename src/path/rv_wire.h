#ifndef VLINK_RV_WIRE_H
#define VLINK_RV_WIRE_H
#include "path/rendezvous.h"
#include "core/endpoint.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define RV_MAGIC 0x52563031u /* "RV01" */
#define RV_DUAL 0x52563032u /* RV02: register = id + TTL; result = id + family + [port + IP] */
#define RV_REGISTER 0x01
#define RV_REG_OK 0x81
#define RV_LOOKUP 0x02
#define RV_RESULT 0x82
#define RV_LOOKUP_TX 0x04 /* RV02: ID + opaque transaction ID */
#define RV_RESULT_TX 0x84 /* ID + transaction ID + family + optional address */
#define RV_TX_SIZE 12
#define RV_RELAY 0x03
#define RV_RELAYED 0x83

#define RV_MAX_PEERS 16
#define RV_MAX_ADDRS 4
#define RV_TTL_MAX 600
#define RV_PAYLOAD_MAX 1400

static inline int rv_socket(vl_endpoint local, int dual, uint16_t *port) {
    int fd = vl_sock_socket(local.sa.sa_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    socklen_t len = sizeof local;
    if (vl_sock_set_nonblock(fd) < 0 ||
        ep_bind(fd, &local, dual) || vl_sock_getsockname(fd, &local.sa, &len)) {
        vl_sock_close(fd);
        return -1;
    }
    *port = ntohs(local.sa.sa_family == AF_INET ? local.v4.sin_port : local.v6.sin6_port);
    return fd;
}

static inline void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static inline void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static inline uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline int rv_read_endpoint(const uint8_t *p, size_t len, vlink_endpoint *out) {
    if (!len) return 0;
    vlink_endpoint result = {.family = p[0]};
    if (result.family) {
        if (result.family != VLINK_IPV4 && result.family != VLINK_IPV6) return 0;
        size_t bytes = result.family == VLINK_IPV4 ? 4 : 16;
        if (len != 3 + bytes || !(result.port = get16(p + 1))) return 0;
        memcpy(result.address, p + 3, bytes);
    } else if (len != 1) return 0;
    if (out) *out = result;
    return 1;
}

static inline size_t put_addr(uint8_t *p, const vlink_rv_addr *a) {
    put32(p, a->ip);
    put16(p + 4, a->port);
    return 6;
}

static inline int read_addr(const uint8_t *p, size_t len, size_t *pos, vlink_rv_addr *a) {
    if (*pos + 6 > len) return -1;
    a->ip = get32(p + *pos);
    a->port = get16(p + *pos + 4);
    *pos += 6;
    return 0;
}

#endif
