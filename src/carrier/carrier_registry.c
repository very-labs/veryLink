#include "vlink_carrier_ops.h"
#include "../platform/vlink_os.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int valid_carrier_name(const char *s) {
    if (!s || !*s) return 0;
    size_t n = 0;
    for (; s[n]; ++n) {
        unsigned char c = (unsigned char)s[n];
        if (n >= VLINK_CARRIER_MAX_NAME - 1u) return 0;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return n > 0;
}

void vlink_carrier_registry_init(vlink_carrier_registry *reg) {
    if (!reg) return;
    memset(reg, 0, sizeof *reg);
}

int vlink_carrier_register(vlink_carrier_registry *reg, const vlink_carrier_ops *ops, void *ctx) {
    if (!reg || !ops || !valid_carrier_name(ops->name) ||
        !ops->dial || !ops->read || !ops->write || !ops->poll_fd || !ops->close) {
        return -1;
    }
    int free_idx = -1;
    for (unsigned i = 0; i < VLINK_CARRIER_MAX_PLUGINS; ++i) {
        if (!reg->slots[i].used) {
            if (free_idx < 0) free_idx = (int)i;
            continue;
        }
        if (strcmp(reg->slots[i].ops->name, ops->name) == 0) return -1;
    }
    if (free_idx < 0) return -1;
    reg->slots[free_idx].used = 1;
    reg->slots[free_idx].ops = ops;
    reg->slots[free_idx].ctx = ctx;
    return 0;
}

int vlink_carrier_unregister(vlink_carrier_registry *reg, const char *name) {
    if (!reg || !name) return -1;
    for (unsigned i = 0; i < VLINK_CARRIER_MAX_PLUGINS; ++i) {
        if (reg->slots[i].used && strcmp(reg->slots[i].ops->name, name) == 0) {
            memset(&reg->slots[i], 0, sizeof reg->slots[i]);
            return 0;
        }
    }
    return -1;
}

const vlink_carrier_slot *vlink_carrier_find(const vlink_carrier_registry *reg, const char *name) {
    if (!reg || !name) return NULL;
    for (unsigned i = 0; i < VLINK_CARRIER_MAX_PLUGINS; ++i) {
        if (reg->slots[i].used && strcmp(reg->slots[i].ops->name, name) == 0) return &reg->slots[i];
    }
    return NULL;
}

/* ---- Built-in TCP Tunnel Carrier (for EasyTier --no-tun / tsnet / proxy tunnel / LAN TCP) ---- */

struct vlink_carrier_conn {
    int fd;
};

static int parse_host_port(const char *ep, char host[128], char port[16]) {
    if (!ep || !*ep) return -1;
    const char *colon = NULL;
    size_t hlen = 0;
    if (ep[0] == '[') {
        const char *rb = strchr(ep + 1, ']');
        if (!rb || rb[1] != ':') return -1;
        hlen = (size_t)(rb - (ep + 1));
        if (hlen == 0 || hlen >= 128) return -1;
        memcpy(host, ep + 1, hlen);
        host[hlen] = '\0';
        colon = rb + 1;
    } else {
        /* Reject unbracketed IPv6 literals (multiple colons without '[...]') */
        const char *first_colon = strchr(ep, ':');
        colon = strrchr(ep, ':');
        if (!colon || colon == ep || first_colon != colon) return -1;
        hlen = (size_t)(colon - ep);
        if (hlen >= 128) return -1;
        memcpy(host, ep, hlen);
        host[hlen] = '\0';
    }
    const char *pstr = colon + 1;
    size_t plen = strlen(pstr);
    if (plen == 0 || plen > 5) return -1;
    unsigned long pval = 0;
    for (size_t i = 0; i < plen; ++i) {
        if (pstr[i] < '0' || pstr[i] > '9') return -1;
        pval = pval * 10u + (unsigned long)(pstr[i] - '0');
    }
    if (pval == 0 || pval > 65535u) return -1;
    memcpy(port, pstr, plen + 1u);
    return 0;
}

static int tcp_tunnel_dial(void *plugin_ctx, const char *endpoint, uint32_t timeout_ms,
                           vlink_carrier_conn **out_conn) {
    (void)plugin_ctx;
    if (!endpoint || !out_conn) return -1;
    *out_conn = NULL;
    char host[128], port[16];
    if (parse_host_port(endpoint, host, port) != 0) return -1;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    vl_os_init();
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = vl_sock_socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        (void)vl_sock_set_nonblock(fd);
#ifndef _WIN32
        int fdfl = fcntl(fd, F_GETFD, 0);
        if (fdfl >= 0) (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
#endif
        int one = 1;
        (void)vl_sock_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
        (void)vl_sock_setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        int rc = vl_sock_connect(fd, ai->ai_addr, (socklen_t)ai->ai_addrlen);
        if (rc == 0) break;
        if (errno == EINPROGRESS || errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd pfd;
            memset(&pfd, 0, sizeof pfd);
#ifdef _WIN32
            pfd.fd = (SOCKET)(uintptr_t)fd;
#else
            pfd.fd = fd;
#endif
            pfd.events = POLLOUT;
            int pr = vl_poll(&pfd, 1, timeout_ms ? (int)(timeout_ms > 30000u ? 30000u : timeout_ms) : 3000);
            int so_err = 0;
            socklen_t sl = sizeof so_err;
            if (pr == 1 && vl_sock_getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) == 0 && so_err == 0)
                break;
        }
        vl_sock_close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;

    vlink_carrier_conn *c = (vlink_carrier_conn *)calloc(1, sizeof *c);
    if (!c) { vl_sock_close(fd); return -1; }
    c->fd = fd;
    *out_conn = c;
    return 0;
}

static ptrdiff_t tcp_tunnel_read(vlink_carrier_conn *conn, uint8_t *buf, size_t cap) {
    if (!conn || conn->fd < 0 || (!buf && cap > 0)) return -1;
    ssize_t n = vl_sock_read(conn->fd, buf, cap);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return VLINK_CARRIER_WOULD_BLOCK;
    return (ptrdiff_t)n;
}

static ptrdiff_t tcp_tunnel_write(vlink_carrier_conn *conn, const uint8_t *buf, size_t len) {
    if (!conn || conn->fd < 0 || (!buf && len > 0)) return -1;
    ssize_t n = vl_sock_write(conn->fd, buf, len);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return VLINK_CARRIER_WOULD_BLOCK;
    return (ptrdiff_t)n;
}

static int tcp_tunnel_poll_fd(vlink_carrier_conn *conn) {
    return conn ? conn->fd : -1;
}

static int tcp_tunnel_telemetry(vlink_carrier_conn *conn, vlink_carrier_telemetry *out) {
    if (!conn || conn->fd < 0 || !out) return -1;
    memset(out, 0, sizeof *out);
#ifdef SO_NWRITE
    int queued = 0;
    socklen_t qlen = sizeof queued;
    if (getsockopt(conn->fd, SOL_SOCKET, SO_NWRITE, &queued, &qlen) == 0 && queued > 0)
        out->tx_queued_bytes = (uint64_t)queued;
#elif defined(TIOCOUTQ)
    int queued = 0;
    if (ioctl(conn->fd, TIOCOUTQ, &queued) == 0 && queued > 0)
        out->tx_queued_bytes = (uint64_t)queued;
#endif
    return 0;
}

static void tcp_tunnel_close(vlink_carrier_conn *conn) {
    if (!conn) return;
    if (conn->fd >= 0) vl_sock_close(conn->fd);
    free(conn);
}

static const vlink_carrier_ops k_tcp_tunnel_ops = {
    .name = "tcp-tunnel",
    .flags = VLINK_CARRIER_RELIABLE | VLINK_CARRIER_OUTSOURCED,
    .dial = tcp_tunnel_dial,
    .read = tcp_tunnel_read,
    .write = tcp_tunnel_write,
    .poll_fd = tcp_tunnel_poll_fd,
    .close = tcp_tunnel_close,
    .send_datagram = NULL,
    .recv_datagram = NULL,
    .get_telemetry = tcp_tunnel_telemetry
};

const vlink_carrier_ops *vlink_carrier_tcp_tunnel_ops(void) {
    return &k_tcp_tunnel_ops;
}
