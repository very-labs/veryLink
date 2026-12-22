#define VLINK_OS_SOCKET_MACROS
#include "rv_wire.h"

struct peer {
    int used;
    uint8_t id[VLINK_RV_ID];
    vlink_rv_addr addrs[RV_MAX_ADDRS];
    int naddrs;
    vl_endpoint source;
    uint32_t version;
    uint64_t expires_ms;
};

struct vlink_rv_server {
    int fd;
    uint16_t port;
    unsigned roles;
    struct peer peers[RV_MAX_PEERS];
};

static uint64_t now_ms(void) {
    return vl_monotonic_ms();
}

/* ---- server ---- */

vlink_rv_server *vlink_rv_server_open(uint16_t port) {
    return vlink_rv_server_bind("0.0.0.0", port);
}

static vlink_rv_server *bind_server(const char *host, uint16_t port, unsigned roles) {
    vl_endpoint local;
    if (!ep_parse(&local, host, port)) return NULL;
    int dual = local.sa.sa_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&local.v6.sin6_addr);
    vlink_rv_server *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->roles = roles;
    s->fd = rv_socket(local, dual, &s->port);
    if (s->fd < 0) {
        free(s);
        return NULL;
    }
    return s;
}

vlink_rv_server *vlink_rv_server_bind_role(const char *host, uint16_t port, vlink_rv_role role) {
    if (role != VLINK_RV_COORDINATOR && role != VLINK_RV_RELAY) return NULL;
    return bind_server(host, port, role);
}

vlink_rv_server *vlink_rv_server_bind(const char *host, uint16_t port) {
    return bind_server(host, port, VLINK_RV_COORDINATOR | VLINK_RV_RELAY);
}

void vlink_rv_server_close(vlink_rv_server *s) {
    if (!s) return;
    if (s->fd >= 0) vl_sock_close(s->fd);
    free(s);
}

int vlink_rv_server_fd(const vlink_rv_server *s) { return s ? s->fd : -1; }
uint16_t vlink_rv_server_port(const vlink_rv_server *s) { return s ? s->port : 0; }

static struct peer *find_peer(vlink_rv_server *s, const uint8_t id[VLINK_RV_ID]) {
    int i;
    for (i = 0; i < RV_MAX_PEERS; i++) {
        if (s->peers[i].used && memcmp(s->peers[i].id, id, VLINK_RV_ID) == 0) return &s->peers[i];
    }
    return NULL;
}

static struct peer *new_peer(vlink_rv_server *s) {
    int i;
    for (i = 0; i < RV_MAX_PEERS; i++) {
        if (!s->peers[i].used) {
            memset(&s->peers[i], 0, sizeof s->peers[i]);
            s->peers[i].used = 1;
            return &s->peers[i];
        }
    }
    /* Evict the oldest. */
    {
        int oldest = 0;
        for (i = 1; i < RV_MAX_PEERS; i++) {
            if (s->peers[i].expires_ms < s->peers[oldest].expires_ms) oldest = i;
        }
        memset(&s->peers[oldest], 0, sizeof s->peers[oldest]);
        s->peers[oldest].used = 1;
        return &s->peers[oldest];
    }
}

int vlink_rv_server_poll(vlink_rv_server *s) {
    uint8_t buf[2048];
    vl_endpoint from = {0};
    socklen_t fromlen = sizeof from;
    ssize_t n;
    uint8_t op;
    size_t pos = 4;

    if (!s) return 0;
    n = recvfrom(s->fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
    if (n <= 4) return 0;
    uint32_t version = get32(buf);
    if (version != RV_MAGIC && version != RV_DUAL) return 0;
    vlink_endpoint sender;
    if (!ep_export(&from, &sender) || (version == RV_MAGIC && sender.family != VLINK_IPV4)) return 0;
    op = buf[4];
    pos = 5;

    if (op == RV_REGISTER) {
        struct peer entry = {0};
        uint8_t reply[6];
        if (pos + VLINK_RV_ID + 2 > (size_t)n) return 0;
        memcpy(entry.id, buf + pos, VLINK_RV_ID);
        pos += VLINK_RV_ID;
        if (version == RV_MAGIC) {
            entry.naddrs = buf[pos++];
            if (entry.naddrs > RV_MAX_ADDRS) return 0;
            for (int i = 0; i < entry.naddrs; i++) {
                if (read_addr(buf, (size_t)n, &pos, &entry.addrs[i])) return 0;
            }
        }
        if (pos + 2 != (size_t)n) return 0;
        uint16_t ttl = get16(buf + pos);
        if (ttl > RV_TTL_MAX) ttl = RV_TTL_MAX;
        entry.expires_ms = now_ms() + (uint64_t)ttl * 1000ull;
        entry.source = from;
        entry.version = version;
        entry.used = 1;
        struct peer *p = find_peer(s, entry.id);
        if (!p) p = new_peer(s);
        *p = entry;
        put32(reply, version);
        reply[4] = RV_REG_OK;
        reply[5] = 0;
        (void)sendto(s->fd, reply, 6, 0, (struct sockaddr *)&from, fromlen);
        return 1;
    }

    if (op == RV_LOOKUP || (version == RV_DUAL && op == RV_LOOKUP_TX)) {
        if (!(s->roles & VLINK_RV_COORDINATOR)) return 0;
        uint8_t id[VLINK_RV_ID];
        struct peer *p;
        uint8_t reply[512];
        size_t rp = 5;
        int i;

        size_t extra = op == RV_LOOKUP_TX ? RV_TX_SIZE : 0;
        if (pos + VLINK_RV_ID + extra != (size_t)n) return 0;
        memcpy(id, buf + pos, VLINK_RV_ID);
        p = find_peer(s, id);
        put32(reply, version);
        reply[4] = extra ? RV_RESULT_TX : RV_RESULT;
        memcpy(reply + rp, buf + pos, VLINK_RV_ID + extra);
        rp += VLINK_RV_ID + extra;
        vlink_endpoint ep = {0};
        if (p && p->expires_ms > now_ms()) ep_export(&p->source, &ep);
        if (version == RV_DUAL) {
            /* Interface indices are local to the server, never portable. */
            if (ep.scope_id) ep.family = 0;
            reply[rp++] = ep.family;
            if (ep.family) {
                size_t bytes = ep.family == VLINK_IPV4 ? 4 : 16;
                put16(reply + rp, ep.port);
                memcpy(reply + rp + 2, ep.address, bytes);
                rp += 2 + bytes;
            }
        } else if (ep.family == VLINK_IPV4) {
            vlink_rv_addr observed = {get32(ep.address), ep.port};
            reply[rp++] = p->naddrs ? (uint8_t)p->naddrs : 1;
            for (i = 0; i < p->naddrs; i++) rp += put_addr(reply + rp, &p->addrs[i]);
            if (!p->naddrs) rp += put_addr(reply + rp, &observed);
            rp += put_addr(reply + rp, &observed);
        } else {
            reply[rp++] = 0;
            memset(reply + rp, 0, 6);
            rp += 6;
        }
        (void)sendto(s->fd, reply, rp, 0, (struct sockaddr *)&from, fromlen);
        return 1;
    }

    if (op == RV_RELAY) {
        if (!(s->roles & VLINK_RV_RELAY)) return 0;
        uint8_t dst[VLINK_RV_ID];
        uint16_t len;
        struct peer *p;
        uint8_t reply[1600];
        size_t rp = 5;

        if (pos + VLINK_RV_ID + 2 > (size_t)n) return 0;
        memcpy(dst, buf + pos, VLINK_RV_ID);
        pos += VLINK_RV_ID;
        len = get16(buf + pos);
        pos += 2;
        if (!len || len > RV_PAYLOAD_MAX || pos + len != (size_t)n) return 0;
        p = find_peer(s, dst);
        uint64_t now = now_ms();
        if (!p || p->expires_ms <= now) return 1;
        put32(reply, p->version);
        reply[4] = RV_RELAYED;
        /* Source id: the relayed datagram is from the sender's registered id. */
        {
            /* The sender is identified by its observed address. */
            struct peer *src = NULL;
            int i;
            for (i = 0; i < RV_MAX_PEERS; i++) {
                if (s->peers[i].used && s->peers[i].expires_ms > now &&
                    same_peer(&s->peers[i].source, &from)) {
                    src = &s->peers[i];
                    break;
                }
            }
            if (!src) return 0;
            memcpy(reply + rp, src->id, VLINK_RV_ID);
            rp += VLINK_RV_ID;
        }
        put16(reply + rp, len);
        rp += 2;
        memcpy(reply + rp, buf + pos, len);
        rp += len;
        (void)sendto(s->fd, reply, rp, 0, &p->source.sa, ep_len(&p->source));
        return 1;
    }
    return 0;
}
