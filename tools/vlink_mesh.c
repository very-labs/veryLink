/*
 * vlink-mesh — Zero-TUN Userspace Mesh & SOCKS5 Daemon.
 *
 * Multi-threaded loopback RFC 1928 SOCKS5 (`127.0.0.1:PORT`) with `vlink_mesh_ctrl` MagicDNS
 * (`*.vlink` / `100.64.x.y`), `vlink_mesh_socks` SSRF + post-DNS rebinding guards, bounded worker
 * pool (max 64 concurrent connections), and kernel-authenticated `vlink_local_ipc` status socket.
 */
#define _POSIX_C_SOURCE 200809L
#include "vlink_mesh_ctrl.h"
#include "vlink_mesh_socks.h"
#include "vlink_udp_fwd.h"
#include "vlink_ext.h"
#include "vlink_local_ipc.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum { DEFAULT_MAX_WORKERS = 64, DEFAULT_IDLE_TIMEOUT_MS = 120000, DEFAULT_CONNECT_TIMEOUT_MS = 5000 };
static unsigned g_max_workers = DEFAULT_MAX_WORKERS;
static int g_idle_timeout_ms = DEFAULT_IDLE_TIMEOUT_MS;
static int g_connect_timeout_ms = DEFAULT_CONNECT_TIMEOUT_MS;

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "g_stop must be lock-free for signal safety");
static _Atomic int g_stop = 0;
static _Atomic unsigned g_workers = 0;
static void on_sig(int s) { (void)s; atomic_store_explicit(&g_stop, 1, memory_order_relaxed); }

typedef struct mesh_route_map {
    int used;
    char pubkey[65];
    char target_host[64];
    uint16_t target_port;
} mesh_route_map;

static vlink_mesh_roster g_roster;
static mesh_route_map g_maps[VLINK_MESH_MAX_NODES];
static vlink_socks_policy g_policy = { .allow_loopback = 0, .allow_private_lan = 1, .allow_exit_node = 0 };
static vlink_udpfwd g_udpfwd;
static int g_udp_lfd = -1;
static int g_udp_ufds[VLINK_UDPFWD_MAX_FLOWS]; /* Dedicated 127.0.0.1:0 upstream socket per flow (zero cross-client leakage!) */
static uint16_t g_udp_flow_ids[VLINK_UDPFWD_MAX_FLOWS];
static uint16_t g_udp_target_port = 0;
static struct sockaddr_in g_udp_peer;
static int g_udp_peer_enabled = 0;
static vlink_ext_registry g_udp_ext;

static void set_nonblock_or(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void close_udp_slot(size_t i) {
    if (g_udp_ufds[i] >= 0) { close(g_udp_ufds[i]); g_udp_ufds[i] = -1; }
    g_udp_flow_ids[i] = 0;
}

static void sync_udp_flow_sockets(uint64_t now_ms) {
    vlink_udpfwd_sweep(&g_udpfwd, now_ms);
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
        if (!g_udpfwd.flows[i].used || g_udpfwd.flows[i].flow_id != g_udp_flow_ids[i]) {
            close_udp_slot(i);
        }
    }
}

static int ensure_udp_flow(uint16_t fid, uint16_t port, const uint8_t *tag, size_t tag_len, uint64_t now_ms) {
    if (fid == 0 || port == 0 || tag_len > sizeof g_udpfwd.flows[0].client_tag) return -1;
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
        if (g_udpfwd.flows[i].used && g_udpfwd.flows[i].flow_id == fid) {
            if (g_udpfwd.flows[i].target_port != port ||
                g_udpfwd.flows[i].client_tag_len != (uint8_t)tag_len ||
                memcmp(g_udpfwd.flows[i].client_tag, tag, tag_len) != 0)
                return -1; /* Reject flow-ID/port/client collision */
            g_udpfwd.flows[i].last_seen_ms = now_ms;
            return 0;
        }
    }
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
        if (!g_udpfwd.flows[i].used) {
            memset(&g_udpfwd.flows[i], 0, sizeof g_udpfwd.flows[i]);
            g_udpfwd.flows[i].used = 1;
            g_udpfwd.flows[i].flow_id = fid;
            g_udpfwd.flows[i].target_port = port;
            g_udpfwd.flows[i].last_seen_ms = now_ms;
            g_udpfwd.flows[i].client_tag_len = (uint8_t)tag_len;
            memcpy(g_udpfwd.flows[i].client_tag, tag, tag_len);
            return 0;
        }
    }
    return -1;
}

static int ensure_udp_slot_fd(uint16_t fid, uint16_t port) {
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
        if (!g_udpfwd.flows[i].used || g_udpfwd.flows[i].flow_id != fid ||
            g_udpfwd.flows[i].target_port != port) continue;
        if (g_udp_ufds[i] >= 0 && g_udp_flow_ids[i] == fid) return g_udp_ufds[i];
        close_udp_slot(i);
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return -1;
        struct sockaddr_in ubind, upeer;
        memset(&ubind, 0, sizeof ubind);
        ubind.sin_family = AF_INET;
        ubind.sin_port = 0;
        inet_pton(AF_INET, "127.0.0.1", &ubind.sin_addr);
        memset(&upeer, 0, sizeof upeer);
        upeer.sin_family = AF_INET;
        upeer.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &upeer.sin_addr);
        if (bind(fd, (struct sockaddr *)&ubind, sizeof ubind) != 0 ||
            connect(fd, (struct sockaddr *)&upeer, sizeof upeer) != 0) {
            close(fd);
            return -1;
        }
        set_nonblock_or(fd);
        g_udp_ufds[i] = fd;
        g_udp_flow_ids[i] = fid;
        return fd;
    }
    return -1;
}

static uint64_t monotonic_ms(void);

static void on_mesh_udp_deliver(void *ctx, uint16_t fid, uint16_t port, uint8_t flags,
                                uint8_t dscp, const uint8_t *payload, size_t len) {
    (void)ctx; (void)dscp;
    if (!payload || len == 0 || !vlink_udpfwd_port_allowed(&g_udpfwd, port)) return;
    const vlink_udpfwd_flow *flow = vlink_udpfwd_lookup_flow(&g_udpfwd, fid);
    if (flags & VLINK_UDPFWD_FLAG_REPLY) {
        if (flow && flow->client_tag_len == 6u && g_udp_lfd >= 0) {
            /* Refresh flow activity on downlink REPLY so unidirectional UDP streams do not time out */
            for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
                if (g_udpfwd.flows[i].used && g_udpfwd.flows[i].flow_id == fid) {
                    g_udpfwd.flows[i].last_seen_ms = monotonic_ms();
                    break;
                }
            }
            struct sockaddr_in dst;
            memset(&dst, 0, sizeof dst);
            dst.sin_family = AF_INET;
            memcpy(&dst.sin_addr.s_addr, flow->client_tag, 4);
            memcpy(&dst.sin_port, flow->client_tag + 4, 2);
            (void)sendto(g_udp_lfd, payload, len, 0,
                         (struct sockaddr *)&dst, sizeof dst);
        }
        return; /* Never fall through to upstream send() for REPLY frames */
    }
    int fd = ensure_udp_slot_fd(fid, port);
    if (fd >= 0) (void)send(fd, payload, len, 0);
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, 0);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int parse_u16_strict(const char *s, uint16_t *out) {
    if (!s || !*s || !out) return -1;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v > 65535ul) return -1;
    *out = (uint16_t)v;
    return 0;
}

static int load_routes_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    char line[256];
    while (fgets(line, sizeof line, fp)) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1u && line[len - 1u] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {}
            continue; /* Skip truncated line */
        }
        char *save = NULL;
        char *host = strtok_r(line, " \t\r\n", &save);
        if (!host || host[0] == '#') continue;
        char *pub = strtok_r(NULL, " \t\r\n", &save);
        char *tip = strtok_r(NULL, " \t\r\n", &save);
        char *tport_s = strtok_r(NULL, " \t\r\n", &save);
        uint16_t tport = 0;
        struct in_addr v4;
        if (!pub || !tip || !tport_s || parse_u16_strict(tport_s, &tport) != 0 ||
            inet_pton(AF_INET, tip, &v4) != 1) continue;
        if (vlink_mesh_roster_upsert(&g_roster, pub, host, "mesh", "member", 0, 1) != 0) continue;
        mesh_route_map *slot = NULL;
        for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
            if (g_maps[i].used && strcmp(g_maps[i].pubkey, pub) == 0) { slot = &g_maps[i]; break; }
            if (!g_maps[i].used && !slot) slot = &g_maps[i];
        }
        if (!slot) continue;
        slot->used = 1;
        memcpy(slot->pubkey, pub, 65u);
        snprintf(slot->target_host, sizeof slot->target_host, "%s", tip);
        slot->target_port = tport;
    }
    fclose(fp);
    return 0;
}

static const mesh_route_map *find_map(const char *pubkey) {
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i)
        if (g_maps[i].used && strcmp(g_maps[i].pubkey, pubkey) == 0) return &g_maps[i];
    return NULL;
}

static int connect_nonblock(int family, int socktype, int protocol,
                            const struct sockaddr *addr, socklen_t addrlen) {
    int fd = socket(family, socktype, protocol);
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return -1;
    }
    int rc = connect(fd, addr, addrlen);
    if (rc != 0) {
        if (errno != EINPROGRESS) { close(fd); return -1; }
        int waited = 0;
        while (waited < g_connect_timeout_ms && !atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            struct pollfd pfd = {.fd = fd, .events = POLLOUT};
            int pr = poll(&pfd, 1, 250);
            if (pr == 0) { waited += 250; continue; }
            if (pr < 0) { if (errno == EINTR) continue; close(fd); return -1; }
            int so_err = 0;
            socklen_t elen = sizeof so_err;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) {
                close(fd);
                return -1;
            }
            break;
        }
        if (waited >= g_connect_timeout_ms || atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            close(fd);
            return -1;
        }
    }
    (void)fcntl(fd, F_SETFL, flags); /* Restore blocking mode for pump_pair */
    return fd;
}

static int connect_tcp(const char *host, uint16_t port) {
    char pstr[16];
    snprintf(pstr, sizeof pstr, "%u", (unsigned)port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        /* Post-DNS SSRF double-check with roster=NULL (blocks DNS rebinding to loopback, IMDS, AND 100.64.x.y!) */
        if (it->ai_family == AF_INET) {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)it->ai_addr;
            vlink_socks_target resolved = {.atyp = VLINK_SOCKS_ATYP_IPV4, .port = port};
            memcpy(resolved.ip, &sa->sin_addr, 4u);
            if (vlink_mesh_socks_route(&resolved, &g_policy, NULL, NULL) != VLINK_SOCKS_REP_OK)
                continue;
        } else if (it->ai_family == AF_INET6) {
            const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)it->ai_addr;
            vlink_socks_target resolved = {.atyp = VLINK_SOCKS_ATYP_IPV6, .port = port};
            memcpy(resolved.ip, &sa6->sin6_addr, 16u);
            if (vlink_mesh_socks_route(&resolved, &g_policy, NULL, NULL) != VLINK_SOCKS_REP_OK)
                continue;
        } else {
            continue;
        }
        fd = connect_nonblock(it->ai_family, it->ai_socktype, it->ai_protocol, it->ai_addr, it->ai_addrlen);
        if (fd >= 0) break;
    }
    freeaddrinfo(res);
    return fd;
}

static ssize_t recv_retry(int fd, uint8_t *buf, size_t len) {
    for (;;) {
        ssize_t n = recv(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}

static void pump_pair(int a, int b) {
    struct pollfd pfds[2] = { {.fd = a, .events = POLLIN}, {.fd = b, .events = POLLIN} };
    int eof[2] = {0, 0};
    uint8_t buf[16384];
    int idle_ms = 0;
    while (!atomic_load_explicit(&g_stop, memory_order_relaxed) && !(eof[0] && eof[1])) {
        pfds[0].events = eof[0] ? 0 : POLLIN;
        pfds[1].events = eof[1] ? 0 : POLLIN;
        int pr = poll(pfds, 2, 500);
        if (pr == 0) {
            idle_ms += 500;
            if (idle_ms >= g_idle_timeout_ms) return;
            continue;
        }
        if (pr < 0) { if (errno == EINTR) continue; return; }
        idle_ms = 0;
        for (int i = 0; i < 2; ++i) {
            if (pfds[i].revents & POLLNVAL) return;
            if (eof[i] || !(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            ssize_t n = recv_retry(pfds[i].fd, buf, sizeof buf);
            if (n <= 0) {
                eof[i] = 1;
                (void)shutdown(pfds[1 - i].fd, SHUT_WR); /* Preserve TCP half-close semantics! */
                continue;
            }
            if (send_all(pfds[1 - i].fd, buf, (size_t)n) != 0) return;
        }
    }
}

static void handle_socks_client(int cfd) {
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    uint8_t buf[512];
    size_t have = 0;
    uint8_t greply[2] = {0x05, 0xff};
    int gcons = 0;
    while (have < sizeof buf) {
        ssize_t r = recv_retry(cfd, buf + have, sizeof(buf) - have);
        if (r <= 0) { close(cfd); return; }
        have += (size_t)r;
        gcons = vlink_mesh_socks_parse_greeting(buf, have, greply);
        if (gcons != 0) break;
    }
    if (send_all(cfd, greply, 2) != 0 || gcons <= 0) { close(cfd); return; }

    size_t rem = have - (size_t)gcons;
    if (rem > 0) memmove(buf, buf + gcons, rem);
    while (rem < sizeof buf) {
        vlink_socks_target tgt;
        vlink_socks_reply rep = VLINK_SOCKS_REP_GENERAL_FAILURE;
        int rc = vlink_mesh_socks_parse_connect(buf, rem, &tgt, &rep);
        if (rc == 0) {
            ssize_t r = recv_retry(cfd, buf + rem, sizeof(buf) - rem);
            if (r <= 0) { close(cfd); return; }
            rem += (size_t)r;
            continue;
        }
        uint8_t srep[10];
        if (rc < 0) {
            vlink_mesh_socks_build_reply(rep, srep);
            (void)send_all(cfd, srep, sizeof srep);
            close(cfd);
            return;
        }
        const vlink_mesh_node *peer = NULL;
        rep = vlink_mesh_socks_route(&tgt, &g_policy, &g_roster, &peer);
        if (rep != VLINK_SOCKS_REP_OK) {
            vlink_mesh_socks_build_reply(rep, srep);
            (void)send_all(cfd, srep, sizeof srep);
            close(cfd);
            return;
        }

        int ufd = -1;
        if (peer) {
            const mesh_route_map *m = find_map(peer->pubkey);
            if (m) {
                uint16_t dport = m->target_port ? m->target_port : tgt.port;
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof sa);
                sa.sin_family = AF_INET;
                sa.sin_port = htons(dport);
                if (inet_pton(AF_INET, m->target_host, &sa.sin_addr) == 1) {
                    ufd = connect_nonblock(AF_INET, SOCK_STREAM, 0, (struct sockaddr *)&sa, sizeof sa);
                }
            }
        } else {
            char hbuf[INET6_ADDRSTRLEN];
            const char *dst_host = NULL;
            if (tgt.atyp == VLINK_SOCKS_ATYP_DOMAIN) dst_host = tgt.domain;
            else if (tgt.atyp == VLINK_SOCKS_ATYP_IPV4) dst_host = inet_ntop(AF_INET, tgt.ip, hbuf, sizeof hbuf);
            else if (tgt.atyp == VLINK_SOCKS_ATYP_IPV6) dst_host = inet_ntop(AF_INET6, tgt.ip, hbuf, sizeof hbuf);
            if (dst_host) ufd = connect_tcp(dst_host, tgt.port);
        }

        if (ufd < 0) {
            vlink_mesh_socks_build_reply(VLINK_SOCKS_REP_HOST_UNREACHABLE, srep);
            (void)send_all(cfd, srep, sizeof srep);
            close(cfd);
            return;
        }
        vlink_mesh_socks_build_reply(VLINK_SOCKS_REP_OK, srep);
        if (send_all(cfd, srep, sizeof srep) == 0) {
            /* Clear short handshake timeouts before entering long-lived keepalive pump */
            struct timeval notv = {.tv_sec = 0, .tv_usec = 0};
            (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &notv, sizeof notv);
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &notv, sizeof notv);
            /* Forward any pipelined bytes received after the SOCKS5 CONNECT header */
            size_t extra = rem - (size_t)rc;
            if (extra == 0 || send_all(ufd, buf + rc, extra) == 0)
                pump_pair(cfd, ufd);
        }
        close(ufd);
        close(cfd);
        return;
    }
    close(cfd);
}

static void *socks_worker(void *arg) {
    int cfd = *(int *)arg;
    free(arg);
    handle_socks_client(cfd);
    atomic_fetch_sub(&g_workers, 1u);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: vlink-mesh SOCKS_PORT [--routes FILE] [--allow-exit] [--allow-loopback] [--ipc ENDPOINT] [--udp-allow PORT|MIN-MAX] [--udp-bridge LISTEN:TARGET] [--udp-peer HOST:PORT]\n");
        return 2;
    }
    uint16_t socks_port = 0;
    if (parse_u16_strict(argv[1], &socks_port) != 0) return 2;
    const char *routes_file = NULL, *ipc_ep = NULL, *udp_peer_spec = NULL;
    uint16_t udp_listen_port = 0;
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) { g_udp_ufds[i] = -1; g_udp_flow_ids[i] = 0; }
    vlink_udpfwd_init(&g_udpfwd, on_mesh_udp_deliver, NULL);
    vlink_ext_registry_init(&g_udp_ext);
    if (vlink_udpfwd_register(&g_udp_ext, &g_udpfwd) != 0) return 2;
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--routes")) { if (i + 1 >= argc) return 2; routes_file = argv[++i]; }
        else if (!strcmp(argv[i], "--ipc")) { if (i + 1 >= argc) return 2; ipc_ep = argv[++i]; }
        else if (!strcmp(argv[i], "--max-workers")) {
            if (i + 1 >= argc) return 2;
            uint16_t v = 0;
            if (parse_u16_strict(argv[++i], &v) != 0 || v < 1u || v > 4096u) return 2;
            g_max_workers = v;
        } else if (!strcmp(argv[i], "--idle-timeout-ms")) {
            if (i + 1 >= argc) return 2;
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 1000L || v > 3600000L) return 2;
            g_idle_timeout_ms = (int)v;
        } else if (!strcmp(argv[i], "--connect-timeout-ms")) {
            if (i + 1 >= argc) return 2;
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 100L || v > 60000L) return 2;
            g_connect_timeout_ms = (int)v;
        }
        else if (!strcmp(argv[i], "--allow-exit")) g_policy.allow_exit_node = 1;
        else if (!strcmp(argv[i], "--allow-loopback")) g_policy.allow_loopback = 1;
        else if (!strcmp(argv[i], "--udp-allow")) {
            if (i + 1 >= argc) return 2;
            const char *spec = argv[++i];
            const char *dash = strchr(spec, '-');
            uint16_t pmin = 0, pmax = 0;
            if (dash) {
                char a[16];
                size_t al = (size_t)(dash - spec);
                if (al == 0 || al >= sizeof a) return 2;
                memcpy(a, spec, al); a[al] = '\0';
                if (parse_u16_strict(a, &pmin) != 0 || parse_u16_strict(dash + 1, &pmax) != 0 ||
                    vlink_udpfwd_allow_range(&g_udpfwd, pmin, pmax) != 0) return 2;
            } else {
                if (parse_u16_strict(spec, &pmin) != 0 || vlink_udpfwd_allow_port(&g_udpfwd, pmin) != 0) return 2;
            }
        } else if (!strcmp(argv[i], "--udp-peer")) {
            if (i + 1 >= argc) return 2;
            udp_peer_spec = argv[++i];
        } else if (!strcmp(argv[i], "--udp-bridge")) {
            if (i + 1 >= argc) return 2;
            const char *spec = argv[++i];
            const char *col = strchr(spec, ':');
            if (!col || col == spec) return 2;
            char a[16];
            size_t al = (size_t)(col - spec);
            if (al >= sizeof a) return 2;
            memcpy(a, spec, al); a[al] = '\0';
            if (parse_u16_strict(a, &udp_listen_port) != 0 || parse_u16_strict(col + 1, &g_udp_target_port) != 0 ||
                udp_listen_port == 0u || g_udp_target_port == 0u)
                return 2;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    vlink_mesh_roster_init(&g_roster, NULL, NULL, NULL);
    if (udp_peer_spec) {
        char host[64];
        const char *col = strrchr(udp_peer_spec, ':');
        uint16_t port = 0;
        if (!col || col == udp_peer_spec || (size_t)(col - udp_peer_spec) >= sizeof host ||
            parse_u16_strict(col + 1, &port) != 0 || port == 0) return 2;
        memcpy(host, udp_peer_spec, (size_t)(col - udp_peer_spec));
        host[col - udp_peer_spec] = '\0';
        memset(&g_udp_peer, 0, sizeof g_udp_peer);
        g_udp_peer.sin_family = AF_INET;
        if (inet_pton(AF_INET, host, &g_udp_peer.sin_addr) != 1 ||
            ntohl(g_udp_peer.sin_addr.s_addr) != 0x7f000001u) return 2;
        g_udp_peer.sin_port = htons(port);
        g_udp_peer_enabled = 1;
    }
    if (routes_file && load_routes_file(routes_file) != 0) {
        fprintf(stderr, "error: failed to load routes file %s\n", routes_file);
        return 1;
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 1;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof lsa);
    lsa.sin_family = AF_INET;
    lsa.sin_port = htons(socks_port);
    inet_pton(AF_INET, "127.0.0.1", &lsa.sin_addr);
    if (bind(lfd, (struct sockaddr *)&lsa, sizeof lsa) != 0 || listen(lfd, 32) != 0) {
        close(lfd);
        return 1;
    }
    socklen_t slen = sizeof lsa;
    (void)getsockname(lfd, (struct sockaddr *)&lsa, &slen);
    uint16_t bound_port = ntohs(lsa.sin_port);

    vlink_ipc_server *ipc = NULL;
    if (ipc_ep && vlink_ipc_listen(ipc_ep, VLINK_IPC_SAME_UID_ONLY | VLINK_IPC_EXCLUSIVE_FIRST_INSTANCE, &ipc) != 0) {
        close(lfd);
        return 1;
    }

    /* Optional loopback-only UDP forwarder bridge (`vlink_udp_fwd`, strictly gated by --udp-allow) */
    if (udp_listen_port && g_udp_target_port) {
        if (!vlink_udpfwd_port_allowed(&g_udpfwd, g_udp_target_port)) {
            fprintf(stderr, "error: --udp-bridge target port %u not in --udp-allow allowlist\n", (unsigned)g_udp_target_port);
            if (ipc) vlink_ipc_server_close(ipc);
            close(lfd);
            return 2;
        }
        g_udp_lfd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in usa;
        memset(&usa, 0, sizeof usa);
        usa.sin_family = AF_INET;
        usa.sin_port = htons(udp_listen_port);
        inet_pton(AF_INET, "127.0.0.1", &usa.sin_addr);
        if (g_udp_lfd < 0 || bind(g_udp_lfd, (struct sockaddr *)&usa, sizeof usa) != 0) {
            if (g_udp_lfd >= 0) close(g_udp_lfd);
            if (ipc) vlink_ipc_server_close(ipc);
            close(lfd);
            return 1;
        }
        set_nonblock_or(g_udp_lfd);
    }

    printf("READY %u\n", (unsigned)bound_port);
    fflush(stdout);

    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        struct pollfd pfds[3 + VLINK_UDPFWD_MAX_FLOWS];
        int pfd_flow_slot[3 + VLINK_UDPFWD_MAX_FLOWS];
        int nfds = 0, idx_tcp = -1, idx_ipc = -1, idx_ul = -1;
        idx_tcp = nfds; pfd_flow_slot[nfds] = -1; pfds[nfds++] = (struct pollfd){ .fd = lfd, .events = POLLIN };
        if (ipc && vlink_ipc_server_fd(ipc) >= 0) {
            idx_ipc = nfds; pfd_flow_slot[nfds] = -1; pfds[nfds++] = (struct pollfd){ .fd = vlink_ipc_server_fd(ipc), .events = POLLIN };
        }
        if (g_udp_lfd >= 0) {
            sync_udp_flow_sockets(monotonic_ms());
            idx_ul = nfds; pfd_flow_slot[nfds] = -1; pfds[nfds++] = (struct pollfd){ .fd = g_udp_lfd, .events = POLLIN };
            for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) {
                if (g_udp_ufds[i] >= 0) {
                    pfd_flow_slot[nfds] = (int)i;
                    pfds[nfds++] = (struct pollfd){ .fd = g_udp_ufds[i], .events = POLLIN };
                }
            }
        }
        int pr = poll(pfds, (nfds_t)nfds, 100);
        if (pr <= 0) continue;
        if (idx_ul >= 0 && (pfds[idx_ul].revents & POLLIN)) {
            uint8_t buf[VLINK_UDPFWD_HDR_LEN + VLINK_UDPFWD_MAX_PAYLOAD + 1u];
            struct sockaddr_in from;
            socklen_t flen = sizeof from;
            ssize_t rn = recvfrom(g_udp_lfd, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen);
            int from_peer = g_udp_peer_enabled && flen >= sizeof from &&
                from.sin_family == AF_INET && from.sin_addr.s_addr == g_udp_peer.sin_addr.s_addr &&
                from.sin_port == g_udp_peer.sin_port;
            if (from_peer && rn > 0 && (size_t)rn <= VLINK_UDPFWD_HDR_LEN + VLINK_UDPFWD_MAX_PAYLOAD) {
                uint16_t fid = 0, port = 0;
                uint8_t flags = 0, dscp = 0;
                const uint8_t *payload = NULL; size_t plen = 0;
                if (vlink_udpfwd_decode(buf, (size_t)rn, &fid, &port, &flags, &dscp, &payload, &plen) == 0 &&
                    vlink_udpfwd_port_allowed(&g_udpfwd, port)) {
                    int ok = 1;
                    /* Never pre-create a flow on REPLY (prevents spoofed REPLY reflection). */
                    if (!(flags & VLINK_UDPFWD_FLAG_REPLY)) {
                        uint8_t tag[6];
                        memcpy(tag, &from.sin_addr.s_addr, 4);
                        memcpy(tag + 4, &from.sin_port, 2);
                        ok = (ensure_udp_flow(fid, port, tag, sizeof tag, monotonic_ms()) == 0);
                    }
                    if (ok) {
                        (void)vlink_ext_dispatch(&g_udp_ext, VLINK_UDPFWD_CAP_BIT,
                                                 VLINK_UDPFWD_MSG_DATA, buf, (size_t)rn);
                    }
                }
            } else if (!from_peer && rn > 0 && (size_t)rn <= VLINK_UDPFWD_MAX_PAYLOAD && flen >= sizeof(struct sockaddr_in) &&
                from.sin_family == AF_INET && ntohl(from.sin_addr.s_addr) == 0x7f000001u) {
                uint8_t tag[6];
                memcpy(tag, &from.sin_addr.s_addr, 4);
                memcpy(tag + 4, &from.sin_port, 2);
                uint16_t fid = 0;
                uint8_t wire[VLINK_UDPFWD_HDR_LEN + VLINK_UDPFWD_MAX_PAYLOAD];
                uint64_t now_u = monotonic_ms();
                if (vlink_udpfwd_bind_flow(&g_udpfwd, tag, sizeof tag, g_udp_target_port, now_u, &fid) == 0) {
                    sync_udp_flow_sockets(now_u);
                    int wn = vlink_udpfwd_encode(fid, g_udp_target_port, 0, 0, buf, (size_t)rn, wire, sizeof wire);
                    if (wn > 0) {
                        uint16_t dfid = 0, dport = 0; uint8_t dflags = 0, ddscp = 0;
                        const uint8_t *dp = NULL; size_t dlen = 0;
                        if (g_udp_peer_enabled) {
                            (void)sendto(g_udp_lfd, wire, (size_t)wn, 0,
                                         (struct sockaddr *)&g_udp_peer, sizeof g_udp_peer);
                        } else if (vlink_udpfwd_decode(wire, (size_t)wn, &dfid, &dport, &dflags, &ddscp, &dp, &dlen) == 0 &&
                            vlink_udpfwd_port_allowed(&g_udpfwd, dport)) {
                            g_udpfwd.rx_forwarded++;
                            on_mesh_udp_deliver(NULL, dfid, dport, dflags, ddscp, dp, dlen);
                        }
                    }
                }
            }
        }
        /* Per-flow return UDP delivery: 1:1 socket -> exact client_tag (zero cross-client leakage!) */
        for (int pi = 0; pi < nfds; ++pi) {
            int slot = pfd_flow_slot[pi];
            if (slot < 0 || g_udp_ufds[slot] < 0 || g_udp_ufds[slot] != pfds[pi].fd) continue;
            if (pfds[pi].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                int so_err = 0;
                socklen_t elen = sizeof so_err;
                (void)getsockopt(g_udp_ufds[slot], SOL_SOCKET, SO_ERROR, &so_err, &elen);
                close_udp_slot((size_t)slot);
                continue;
            }
            if (!(pfds[pi].revents & POLLIN)) continue;
            uint8_t buf[VLINK_UDPFWD_MAX_PAYLOAD + 1u];
            ssize_t rn = recv(g_udp_ufds[slot], buf, sizeof buf, 0);
            if (rn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                close_udp_slot((size_t)slot);
                continue;
            }
            if (rn > 0 && (size_t)rn <= VLINK_UDPFWD_MAX_PAYLOAD &&
                g_udpfwd.flows[slot].used && g_udpfwd.flows[slot].flow_id == g_udp_flow_ids[slot] &&
                g_udpfwd.flows[slot].client_tag_len == 6) {
                g_udpfwd.flows[slot].last_seen_ms = monotonic_ms();
                struct sockaddr_in dst;
                memset(&dst, 0, sizeof dst);
                dst.sin_family = AF_INET;
                memcpy(&dst.sin_addr.s_addr, g_udpfwd.flows[slot].client_tag, 4);
                memcpy(&dst.sin_port, g_udpfwd.flows[slot].client_tag + 4, 2);
                if (g_udp_peer_enabled) {
                    uint8_t wire[VLINK_UDPFWD_HDR_LEN + VLINK_UDPFWD_MAX_PAYLOAD];
                    uint16_t rport = g_udpfwd.flows[slot].target_port ? g_udpfwd.flows[slot].target_port : g_udp_target_port;
                    int wn = vlink_udpfwd_encode(g_udp_flow_ids[slot], rport,
                                                 VLINK_UDPFWD_FLAG_REPLY, 0, buf, (size_t)rn,
                                                 wire, sizeof wire);
                    if (wn > 0) (void)sendto(g_udp_lfd, wire, (size_t)wn, 0,
                                             (struct sockaddr *)&g_udp_peer, sizeof g_udp_peer);
                } else {
                    (void)sendto(g_udp_lfd, buf, (size_t)rn, 0, (struct sockaddr *)&dst, sizeof dst);
                }
            }
        }
        if (idx_tcp >= 0 && (pfds[idx_tcp].revents & POLLIN)) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd >= 0) {
                unsigned cur = atomic_fetch_add(&g_workers, 1u);
                int *pfd = (cur < g_max_workers) ? (int *)malloc(sizeof(int)) : NULL;
                pthread_t th;
                if (pfd && (*pfd = cfd, pthread_create(&th, NULL, socks_worker, pfd) == 0)) {
                    pthread_detach(th);
                } else {
                    free(pfd);
                    atomic_fetch_sub(&g_workers, 1u);
                    close(cfd);
                }
            }
        }
        if (idx_ipc >= 0 && (pfds[idx_ipc].revents & POLLIN)) {
            vlink_ipc_conn *c = NULL;
            if (vlink_ipc_accept(ipc, 0, &c) == 1 && c) {
                uint8_t lane = 0, mt = 0; char req[128]; uint32_t rlen = 0;
                if (vlink_ipc_recv_frame(c, &lane, &mt, req, sizeof(req) - 1u, &rlen, 200) == 1) {
                    req[rlen] = '\0';
                    char out[1024];
                    if (strcmp(req, "STATUS") == 0) {
                        unsigned n = 0;
                        for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i)
                            if (g_roster.nodes[i].used && !g_roster.nodes[i].revoked) n++;
                        snprintf(out, sizeof out, "OK port=%u nodes=%u active=%u exit=%d udp_fwd=%llu",
                                 (unsigned)bound_port, n, atomic_load(&g_workers), g_policy.allow_exit_node,
                                 (unsigned long long)g_udpfwd.rx_forwarded);
                    } else {
                        snprintf(out, sizeof out, "DENIED");
                    }
                    (void)vlink_ipc_send_frame(c, lane, mt, out, (uint32_t)strlen(out), 200);
                }
                vlink_ipc_conn_close(c);
            }
        }
    }

    if (g_udp_lfd >= 0) close(g_udp_lfd);
    for (size_t i = 0; i < VLINK_UDPFWD_MAX_FLOWS; ++i) close_udp_slot(i);
    if (ipc) vlink_ipc_server_close(ipc);
    close(lfd);
    for (int i = 0; i < 40 && atomic_load(&g_workers) > 0; ++i) {
        (void)poll(NULL, 0, 50);
    }
    return 0;
}
