#include "path/holepunch.h"
#include "core/endpoint.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define HP_MAGIC 0x56485031u /* "VHP1" */
#define HP_PUNCH 0
#define HP_REPLY 1

struct vlink_holepunch {
    int fd;
    int family, dual;
    uint16_t port;
    uint8_t id[VLINK_HP_ID];
    uint32_t nonce;
};

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

vlink_holepunch *vlink_hp_open(uint16_t bind_port, const uint8_t id[VLINK_HP_ID], uint32_t nonce) {
    return vlink_hp_bind("0.0.0.0", bind_port, id, nonce);
}

vlink_holepunch *vlink_hp_bind(const char *host, uint16_t port, const uint8_t id[VLINK_HP_ID], uint32_t nonce) {
    vl_endpoint addr;
    if (!id || !ep_parse(&addr, host, port)) return NULL;
    vlink_holepunch *h = (vlink_holepunch *)calloc(1, sizeof *h);
    int one = 1;

    if (!h) return NULL;
    h->family = addr.sa.sa_family;
    h->dual = h->family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&addr.v6.sin6_addr);
    h->fd = vl_sock_socket(h->family, SOCK_DGRAM, 0);
    if (h->fd < 0) {
        free(h);
        return NULL;
    }
    vl_sock_setsockopt(h->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    socklen_t len = sizeof addr;
    if (vl_sock_set_nonblock(h->fd) < 0 ||
        ep_bind(h->fd, &addr, h->dual) || vl_sock_getsockname(h->fd, &addr.sa, &len)) {
        vl_sock_close(h->fd);
        free(h);
        return NULL;
    }
    h->port = ntohs(h->family == AF_INET ? addr.v4.sin_port : addr.v6.sin6_port);
    memcpy(h->id, id, VLINK_HP_ID);
    h->nonce = nonce;
    return h;
}

void vlink_hp_close(vlink_holepunch *h) {
    if (!h) return;
    if (h->fd >= 0) vl_sock_close(h->fd);
    free(h);
}

int vlink_hp_fd(const vlink_holepunch *h) { return h ? h->fd : -1; }
uint16_t vlink_hp_port(const vlink_holepunch *h) { return h ? h->port : 0; }

static size_t build(uint8_t *buf, size_t cap, int kind, const uint8_t id[VLINK_HP_ID],
                    uint32_t nonce) {
    if (cap < 41) return 0;
    put32(buf, HP_MAGIC);
    buf[4] = (uint8_t)kind;
    put32(buf + 5, nonce);
    memcpy(buf + 9, id, VLINK_HP_ID);
    return 41;
}

int vlink_hp_punch(vlink_holepunch *h, const vlink_hp_addr *to) {
    if (!to) return -1;
    vlink_endpoint ep = {.family = VLINK_IPV4, .port = to->port};
    put32(ep.address, to->ip);
    return vlink_hp_send_endpoint(h, &ep);
}

int vlink_hp_send_endpoint(vlink_holepunch *h, const vlink_endpoint *to) {
    uint8_t buf[48];
    size_t n;
    vl_endpoint dst;

    if (!h || !ep_import(&dst, to) || !to->port || !ep_for_udp(&dst, h->family, h->dual)) return -1;
    n = build(buf, sizeof buf, HP_PUNCH, h->id, h->nonce);
    return vl_sock_sendto(h->fd, buf, n, 0, &dst.sa, ep_len(&dst)) == (ssize_t)n ? 0 : -1;
}

int vlink_hp_poll(vlink_holepunch *h, vlink_hp_addr *from, uint8_t peer[VLINK_HP_ID],
                  int *is_reply) {
    vlink_endpoint ep;
    uint8_t id[VLINK_HP_ID];
    int reply;
    if (vlink_hp_poll_endpoint(h, &ep, id, &reply) != 1 || ep.family != VLINK_IPV4) return 0;
    if (from) {
        from->ip = get32(ep.address);
        from->port = ep.port;
    }
    if (peer) memcpy(peer, id, sizeof id);
    if (is_reply) *is_reply = reply;
    return 1;
}

int vlink_hp_poll_endpoint(vlink_holepunch *h, vlink_endpoint *from, uint8_t peer[VLINK_HP_ID],
                           int *is_reply) {
    uint8_t buf[64];
    vl_endpoint src = {0};
    socklen_t srclen = sizeof src;
    ssize_t n;
    int kind;

    if (!h) return -1;
    n = vl_sock_recvfrom(h->fd, buf, sizeof buf, 0, &src.sa, &srclen);
    if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
    if (n != 41 || buf[4] > HP_REPLY) return 0;
    if (get32(buf) != HP_MAGIC) return 0;
    if (get32(buf + 5) != h->nonce) return 0; /* not our punch exchange */
    vlink_endpoint ep;
    if (!ep_export(&src, &ep)) return 0;
    kind = buf[4];
    if (kind == HP_PUNCH) {
        uint8_t reply[48];
        size_t rn = build(reply, sizeof reply, HP_REPLY, h->id, h->nonce);
        if (vl_sock_sendto(h->fd, reply, rn, 0, &src.sa, ep_len(&src)) != (ssize_t)rn) return -1;
    }
    if (from) *from = ep;
    if (peer) memcpy(peer, buf + 9, VLINK_HP_ID);
    if (is_reply) *is_reply = kind == HP_REPLY;
    return 1;
}
