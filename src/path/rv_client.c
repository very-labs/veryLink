#define VLINK_OS_SOCKET_MACROS
#include "rv_wire.h"

struct vlink_rv_client {
    int fd;
    uint16_t port;
    vl_endpoint server;
    uint32_t version;
    uint8_t relay_from[VLINK_RV_ID];
    uint8_t relay_buf[RV_PAYLOAD_MAX];
    size_t relay_len;
    int relay_ready;
};

/* ---- client ---- */

static vlink_rv_client *client_open(vl_endpoint server, uint32_t version) {
    vl_endpoint local;
    if (!ep_parse(&local, server.sa.sa_family == AF_INET6 ? "::" : "0.0.0.0", 0)) return NULL;
    vlink_rv_client *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->fd = rv_socket(local, 0, &c->port);
    if (c->fd < 0) {
        free(c);
        return NULL;
    }
    c->server = server;
    c->version = version;
    return c;
}

vlink_rv_client *vlink_rv_client_open_endpoint(const vlink_endpoint *server) {
    vl_endpoint ep;
    if (!ep_import(&ep, server) || !server->port || !ep_for_udp(&ep, ep.sa.sa_family, 0)) return NULL;
    return client_open(ep, RV_DUAL);
}

vlink_rv_client *vlink_rv_client_open(const struct sockaddr_in *server) {
    vl_endpoint ep = {0};
    if (server) ep.v4 = *server;
    return client_open(ep, RV_MAGIC);
}

static int client_send(vlink_rv_client *c, const uint8_t *buf, size_t n) {
    return sendto(c->fd, buf, n, 0, &c->server.sa, ep_len(&c->server)) == (ssize_t)n ? 0 : -1;

}

void vlink_rv_client_close(vlink_rv_client *c) {
    if (!c) return;
    if (c->fd >= 0) vl_sock_close(c->fd);
    free(c);
}

int vlink_rv_client_fd(const vlink_rv_client *c) { return c ? c->fd : -1; }
uint16_t vlink_rv_client_port(const vlink_rv_client *c) { return c ? c->port : 0; }

int vlink_rv_client_register(vlink_rv_client *c, const uint8_t id[VLINK_RV_ID], uint16_t ttl_s) {
    uint8_t buf[128];
    size_t pos = 5;


    if (!c || !id) return -1;
    put32(buf, c->version);
    buf[4] = RV_REGISTER;
    memcpy(buf + pos, id, VLINK_RV_ID);
    pos += VLINK_RV_ID;
    if (c->version == RV_MAGIC) buf[pos++] = 0; /* no fabricated local candidates */
    put16(buf + pos, ttl_s ? ttl_s : 120);
    pos += 2;
    return client_send(c, buf, pos);
}

int vlink_rv_client_lookup(vlink_rv_client *c, const uint8_t id[VLINK_RV_ID]) {
    uint8_t buf[64];
    size_t pos = 5;

    if (!c || !id) return -1;
    put32(buf, c->version);
    buf[4] = RV_LOOKUP;
    memcpy(buf + pos, id, VLINK_RV_ID);
    pos += VLINK_RV_ID;
    return client_send(c, buf, pos);
}

static int client_poll(vlink_rv_client *c, vlink_rv_addr *addrs, int max, vlink_rv_addr *observed,
                       uint8_t *id, vlink_endpoint *endpoint) {
    uint8_t buf[1600];
    vl_endpoint from = {0};
    socklen_t fromlen = sizeof from;
    ssize_t n;

    if (!c) return 0;
    n = recvfrom(c->fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
    if (n <= 5) return 0;
    if (!same_peer(&from, &c->server) || get32(buf) != c->version) return 0;

    if (buf[4] == RV_RESULT) {
        size_t pos = 5 + VLINK_RV_ID;
        if (pos + 1 > (size_t)n) return 0;
        if (c->version == RV_DUAL) {
            if (!rv_read_endpoint(buf + pos, (size_t)n - pos, endpoint)) return 0;
            if (id) memcpy(id, buf + 5, VLINK_RV_ID);
            return 1;
        }
        int count = buf[pos++];
        if (count > RV_MAX_ADDRS || pos + 6u * (count + 1) != (size_t)n) return 0;
        for (int i = 0; i < count; i++) {
            vlink_rv_addr addr;
            if (read_addr(buf, (size_t)n, &pos, &addr)) return 0;
            if (addrs && i < max) addrs[i] = addr;
        }
        if (observed) (void)read_addr(buf, (size_t)n, &pos, observed);
        return 1;
    }

    if (buf[4] == RV_RELAYED) {
        size_t pos = 5;
        uint16_t len;
        if (pos + VLINK_RV_ID + 2 > (size_t)n) return 0;
        if (c->relay_ready) return 0;
        pos += VLINK_RV_ID;
        len = get16(buf + pos);
        pos += 2;
        if (!len || pos + len != (size_t)n || len > sizeof c->relay_buf) return 0;
        memcpy(c->relay_from, buf + 5, VLINK_RV_ID);
        memcpy(c->relay_buf, buf + pos, len);
        c->relay_len = len;
        c->relay_ready = 1;
        return 0;
    }
    return 0;
}

int vlink_rv_client_poll_endpoint(vlink_rv_client *c, uint8_t id[VLINK_RV_ID], vlink_endpoint *observed) {
    return c && c->version == RV_DUAL ? client_poll(c, NULL, 0, NULL, id, observed) : 0;
}

int vlink_rv_client_poll(vlink_rv_client *c, vlink_rv_addr *addrs, int max, vlink_rv_addr *observed) {
    return c && c->version == RV_MAGIC ? client_poll(c, addrs, max, observed, NULL, NULL) : 0;
}

int vlink_rv_client_relay(vlink_rv_client *c, const uint8_t dst[VLINK_RV_ID], const void *payload,
                          size_t len) {
    uint8_t buf[1600];
    size_t pos = 5;

    if (!c || !dst || !payload || !len || len > RV_PAYLOAD_MAX) return -1;
    put32(buf, c->version);
    buf[4] = RV_RELAY;
    memcpy(buf + pos, dst, VLINK_RV_ID);
    pos += VLINK_RV_ID;
    put16(buf + pos, (uint16_t)len);
    pos += 2;
    memcpy(buf + pos, payload, len);
    pos += len;
    return client_send(c, buf, pos);
}

size_t vlink_rv_client_recv_relay(vlink_rv_client *c, uint8_t from[VLINK_RV_ID], void *buf,
                                  size_t cap) {
    size_t n;
    if (!c || !buf || !cap || !c->relay_ready) return 0;
    n = c->relay_len < cap ? c->relay_len : cap;
    memcpy(buf, c->relay_buf, n);
    if (from) memcpy(from, c->relay_from, VLINK_RV_ID);
    c->relay_ready = 0;
    return n;
}
