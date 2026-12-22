#define _POSIX_C_SOURCE 200809L
#include "include/VeryPassBridge.h"
#include <vlink/directory.h>
#include <vlink/named.h>
#include <vlink/service.h>
#include <vlink/vlink.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Defined in bridge.c: returns 1 on OK, 0 on DNS failure, -1 on syntax error */
int vp_internal_resolve_host(const char *host, char out_ip[INET6_ADDRSTRLEN]);

#define VP_FWD_MAX_BRIDGES 64
#define VP_FWD_BUF_CAP     16384

#ifdef MSG_NOSIGNAL
#define VP_SEND_FLAGS MSG_NOSIGNAL
#else
#define VP_SEND_FLAGS 0
#endif

typedef struct {
    int used;
    int fd;
    int is_bulk;          /* 0 = high-priority (weight=4), 1 = low-priority bulk (weight=1) */
    int on_draining;      /* 1 = attached to draining_session during Make-Before-Break hot-swap */
    vlink_stream *stream;
    int stream_ready_seen;
    int stream_eof;       /* Only set after vlink_stream_read() == 0 && vlink_stream_eof() */
    int tcp_eof;
    int tcp_shut_wr;
    int stream_closed;
    int draining;         /* Local TCP closed early; drain inbound stream bytes until EOF so mux slot frees */
    uint64_t drain_since_ms;
    uint64_t last_io_ms;
    uint64_t queued_since_ms;
    uint8_t to_vlink[VP_FWD_BUF_CAP];
    size_t to_vlink_len;
    size_t to_vlink_off;
    uint8_t to_tcp[VP_FWD_BUF_CAP];
    size_t to_tcp_len;
    size_t to_tcp_off;
} fwd_bridge;

struct vp_forwarder {
    char host[256];
    char gateway[65];
    char service[128];
    int via_relay;
    char relay_id[65];
    char entry_route[128];
    uint16_t remote_port;
    uint16_t local_port;
    uint16_t bulk_port;
    int listen_fd;
    int bulk_listen_fd;
    int wake_pipe[2];
    vlink_node *node;

    pthread_t thread;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int startup_done;
    int startup_rc;

    atomic_int stop_flag;
    atomic_int alive;
    atomic_int active_streams;
    atomic_int max_streams;
    atomic_int bulk_max_streams;
    atomic_int net_event_flag; /* 0 = none, 1 = optimistic ping probe, 2 = force reconnect */
};

static uint64_t fwd_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void set_nonblock_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int dfl = fcntl(fd, F_GETFD, 0);
    if (dfl >= 0) (void)fcntl(fd, F_SETFD, dfl | FD_CLOEXEC);
}

static void set_tcp_opts(int fd) {
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof one);
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof one);
#endif
}

static int bind_loopback_listener(uint16_t preferred_port, uint16_t *actual_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof one);
    set_nonblock_cloexec(fd);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(0x7f000001u); /* 127.0.0.1 */
    sa.sin_port = htons(preferred_port);

    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        if (preferred_port == 0) { close(fd); return -1; }
        sa.sin_port = 0;
        if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
            close(fd);
            return -1;
        }
    }
    if (listen(fd, 64) != 0) { close(fd); return -1; }
    socklen_t len = sizeof sa;
    if (getsockname(fd, (struct sockaddr *)&sa, &len) != 0) {
        close(fd);
        return -1;
    }
    *actual_port = ntohs(sa.sin_port);
    return fd;
}

/* Fully release a bridge slot once both directions are finished (or session dropped). */
static void bridge_release(fwd_bridge *b) {
    if (!b->used) return;
    if (b->stream) {
        (void)vlink_stream_close(b->stream);
        b->stream = NULL;
    }
    if (b->fd >= 0) {
        close(b->fd);
        b->fd = -1;
    }
    memset(b, 0, sizeof *b);
    b->fd = -1;
}

/* Abort local TCP & immediately send CHAN_ABORT (STOP_SENDING + RESET_STREAM) to peer
 * so NAS vlinkd stops sending old video/poster bytes in 1 RTT and frees both slots immediately! */
static void bridge_abort_local(fwd_bridge *b, uint64_t now) {
    (void)now;
    if (!b->used) return;
    if (b->fd >= 0) {
        close(b->fd);
        b->fd = -1;
    }
    if (b->stream) {
        vlink_stream_abort(b->stream);
        b->stream = NULL;
    }
    memset(b, 0, sizeof *b);
    b->fd = -1;
}

/* Reclaim the oldest idle open bridge (HTTP/1.1 Keep-Alive) when mux slots are full.
 * Always prefer evicting low-priority bulk bridges before touching high-priority bridges. */
static int evict_idle_bridge(fwd_bridge *bridges, uint64_t now, uint64_t min_idle_ms) {
    for (int pass = 0; pass < 2; ++pass) {
        int want_bulk = (pass == 0) ? 1 : 0;
        int victim = -1;
        uint64_t oldest_io = UINT64_MAX;
        for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i) {
            fwd_bridge *b = &bridges[i];
            if (!b->used || !b->stream || b->draining || b->on_draining || b->is_bulk != want_bulk) continue;
            if (b->to_vlink_off < b->to_vlink_len || b->to_tcp_off < b->to_tcp_len) continue;
            if (now < b->last_io_ms || (now - b->last_io_ms) < min_idle_ms) continue;
            if (b->last_io_ms < oldest_io) {
                oldest_io = b->last_io_ms;
                victim = i;
            }
        }
        if (victim >= 0) {
            bridge_abort_local(&bridges[victim], now);
            return 1;
        }
    }
    return 0;
}

static int map_vlink_rc(vlink_result vrc) {
    switch (vrc) {
    case VLINK_E_IDENTITY: return VP_MISMATCH;
    case VLINK_E_NOT_PAIRED: return VP_STORAGE;
    case VLINK_E_INVALID_ARGUMENT: return VP_INVALID;
    case VLINK_E_REJECTED: return VP_DENIED;
    default: return VP_CONNECTION;
    }
}

/* Non-blocking bidirectional drain pump called during Make-Before-Break reconnect so active
 * in-flight streams on `draining_session` keep transferring BOTH uplink & downlink without freezing! */
static void pump_draining_once(fwd_bridge *bridges, vlink_session *draining_session,
                               vlink_named *draining_named) {
    if (!bridges || !draining_session) return;
    if (draining_named) (void)vlink_named_step(draining_named, fwd_now_ms());
    if (vlink_session_get_state(draining_session) != VLINK_OPEN) return;
    uint64_t now = fwd_now_ms();
    for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i) {
        fwd_bridge *b = &bridges[i];
        if (!b->used || !b->on_draining || !b->stream) continue;
        /* 1. Uplink: non-blocking recv(b->fd) -> to_vlink -> vlink_stream_write */
        if (!b->tcp_eof && b->to_vlink_off == b->to_vlink_len && b->fd >= 0) {
            ssize_t rn = recv(b->fd, b->to_vlink, sizeof b->to_vlink, 0);
            if (rn > 0) {
                b->last_io_ms = now;
                b->to_vlink_off = 0;
                b->to_vlink_len = (size_t)rn;
            } else if (rn == 0) {
                b->tcp_eof = 1;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                bridge_abort_local(b, now);
                continue;
            }
        }
        while (b->to_vlink_off < b->to_vlink_len && vlink_stream_ready(b->stream)) {
            size_t avail = b->to_vlink_len - b->to_vlink_off;
            size_t chunk = avail > 8192 ? 8192 : avail;
            const char *werr = vlink_stream_write(b->stream, b->to_vlink + b->to_vlink_off, chunk);
            if (!werr) {
                b->last_io_ms = now;
                b->to_vlink_off += chunk;
                if (b->to_vlink_off == b->to_vlink_len) b->to_vlink_off = b->to_vlink_len = 0;
            } else if (strcmp(werr, "busy") == 0) {
                break;
            } else {
                bridge_abort_local(b, now);
                break;
            }
        }
        if (!b->used) continue;
        if (b->tcp_eof && b->to_vlink_off == b->to_vlink_len && !b->stream_closed) {
            (void)vlink_stream_close(b->stream);
            b->stream_closed = 1;
        }
        /* 2. Downlink: flush to_tcp + read vlink_stream -> send(b->fd) */
        if (b->to_tcp_off < b->to_tcp_len) {
            ssize_t wn = send(b->fd, b->to_tcp + b->to_tcp_off,
                              b->to_tcp_len - b->to_tcp_off, VP_SEND_FLAGS);
            if (wn > 0) {
                b->last_io_ms = now;
                b->to_tcp_off += (size_t)wn;
                if (b->to_tcp_off == b->to_tcp_len) b->to_tcp_off = b->to_tcp_len = 0;
            } else if (wn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                bridge_abort_local(b, now);
                continue;
            }
        }
        for (int burst = 0; burst < 8 && b->to_tcp_off == b->to_tcp_len && !b->stream_eof; ++burst) {
            size_t r = vlink_stream_read(b->stream, b->to_tcp, sizeof b->to_tcp);
            if (r == 0) {
                if (vlink_stream_eof(b->stream)) b->stream_eof = 1;
                break;
            }
            b->last_io_ms = now;
            b->to_tcp_off = 0;
            b->to_tcp_len = r;
            ssize_t wn = send(b->fd, b->to_tcp, b->to_tcp_len, VP_SEND_FLAGS);
            if (wn > 0) {
                b->to_tcp_off = (size_t)wn;
                if (b->to_tcp_off == b->to_tcp_len) b->to_tcp_off = b->to_tcp_len = 0;
                else break;
            } else if (wn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                break;
            } else {
                bridge_abort_local(b, now);
                break;
            }
        }
        if (b->used && b->stream_eof && b->to_tcp_off == b->to_tcp_len && !b->tcp_shut_wr) {
            (void)shutdown(b->fd, SHUT_WR);
            b->tcp_shut_wr = 1;
        }
        /* Only release once BOTH to_tcp AND to_vlink are completely flushed! */
        if (b->used && b->stream_eof && b->to_tcp_off == b->to_tcp_len &&
            b->to_vlink_off == b->to_vlink_len && (b->stream_closed || b->tcp_eof)) {
            bridge_release(b);
        }
    }
}

static int connect_and_resolve(vp_forwarder *f, fwd_bridge *bridges,
                               vlink_session *draining_session, vlink_named *draining_named,
                               vlink_named **out_named, vlink_session **out_session, char alias_out[64]) {
    *out_named = NULL;
    *out_session = NULL;
    alias_out[0] = '\0';

    char resolved_ip[INET6_ADDRSTRLEN];
    int rres = vp_internal_resolve_host(f->host, resolved_ip);
    if (rres < 0) return VP_INVALID;
    if (rres == 0) return VP_CONNECTION;

    vlink_named *named = NULL;
    vlink_session *s = NULL;
    vlink_result vrc = VLINK_OK;
    uint64_t until = fwd_now_ms() + 12000u;

    if (f->via_relay) {
        vrc = vlink_named_start_session(f->node, VLINK_NAMED_DIAL, resolved_ip, f->remote_port,
                                        f->relay_id, f->gateway, f->entry_route, fwd_now_ms(), &named);
        if (vrc != VLINK_OK || !named) return map_vlink_rc(vrc);
        while (!atomic_load(&f->stop_flag) && fwd_now_ms() < until) {
            if (vlink_poll(f->node, draining_session ? 2 : 10) < 0) { vrc = VLINK_E_IO; break; }
            pump_draining_once(bridges, draining_session, draining_named);
            vrc = vlink_named_step(named, fwd_now_ms());
            if (vrc != VLINK_OK) break;
            s = vlink_named_session(named);
            if (s && vlink_session_get_state(s) == VLINK_OPEN) break;
        }
        if (vrc != VLINK_OK || !s || vlink_session_get_state(s) != VLINK_OPEN) {
            vlink_named_close(named);
            return map_vlink_rc(vrc);
        }
        if (vlink_session_retain(s) != 0) {
            vlink_named_close(named);
            return VP_CONNECTION;
        }
    } else {
        vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
        /* Direct IPv6 / LAN: AUTO races native UDP first (350ms budget for LAN / UDP hole-punch)
         * and seamlessly falls back to direct TCP (e.g. when carrier SPI filters unsolicited IPv6 UDP). */
        dial.transport = VLINK_TRANSPORT_AUTO;
        dial.host = resolved_ip;
        dial.udp_port = f->remote_port;
        dial.tcp_port = f->remote_port;
        dial.udp_timeout_ms = 350;
        dial.timeout_ms = 10000;

        vrc = vlink_dial_peer(f->node, f->gateway, &dial, &s);
        if (vrc != VLINK_OK || !s) return (vrc == VLINK_E_IDENTITY) ? VP_MISMATCH : VP_CONNECTION;
        if (vlink_session_retain(s) != 0) {
            vlink_session_close(s);
            return VP_CONNECTION;
        }
        while (!atomic_load(&f->stop_flag) && vlink_session_get_state(s) == VLINK_CONNECTING && fwd_now_ms() < until) {
            if (vlink_poll(f->node, draining_session ? 2 : 10) < 0) break;
            pump_draining_once(bridges, draining_session, draining_named);
        }
        if (vlink_session_get_state(s) != VLINK_OPEN) {
            vlink_session_close(s);
            vlink_session_release(s);
            return VP_CONNECTION;
        }
    }

    vlink_directory *dir = NULL;
    vrc = vlink_directory_open(s, f->gateway, &dir);
    if (vrc != VLINK_OK || !dir) {
        vlink_session_close(s);
        vlink_session_release(s);
        if (named) vlink_named_close(named);
        return (vrc == VLINK_E_IDENTITY) ? VP_MISMATCH : VP_CONNECTION;
    }

    char cmd[160];
    snprintf(cmd, sizeof cmd, "RESOLVE %s", f->service);
    int rc = VP_CONNECTION;
    if (vlink_directory_request(dir, cmd, fwd_now_ms(), 10000u) == VLINK_OK) {
        char reply[1024];
        while (!atomic_load(&f->stop_flag)) {
            if (named && vlink_named_step(named, fwd_now_ms()) != VLINK_OK) {
                rc = VP_CONNECTION;
                break;
            }
            vrc = vlink_directory_step(dir, fwd_now_ms(), reply);
            if (vrc == VLINK_OK) {
                if (strncmp(reply, "OK ", 3) == 0 && strlen(reply + 3) > 0 && strlen(reply + 3) < 64) {
                    snprintf(alias_out, 64, "%s", reply + 3);
                    rc = VP_OK;
                } else if (strcmp(reply, "DENIED") == 0) {
                    rc = VP_DENIED;
                } else {
                    rc = VP_CONNECTION;
                }
                break;
            }
            if (vrc != VLINK_E_WOULD_BLOCK || vlink_poll(f->node, draining_session ? 2 : 5) < 0) {
                rc = (vrc == VLINK_E_REJECTED) ? VP_DENIED : VP_CONNECTION;
                break;
            }
            pump_draining_once(bridges, draining_session, draining_named);
        }
    }
    vlink_directory_close(dir);

    if (rc != VP_OK) {
        vlink_session_close(s);
        vlink_session_release(s);
        if (named) vlink_named_close(named);
        return rc;
    }
    *out_named = named;
    *out_session = s;
    return VP_OK;
}

static void signal_startup(vp_forwarder *f, int rc) {
    pthread_mutex_lock(&f->mu);
    if (!f->startup_done) {
        f->startup_rc = rc;
        f->startup_done = 1;
        pthread_cond_signal(&f->cv);
    }
    pthread_mutex_unlock(&f->mu);
}

static void *forwarder_thread(void *arg) {
    vp_forwarder *f = (vp_forwarder *)arg;
    fwd_bridge *bridges = (fwd_bridge *)calloc(VP_FWD_MAX_BRIDGES, sizeof *bridges);
    if (!bridges) {
        signal_startup(f, VP_STORAGE);
        return NULL;
    }
    for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i) bridges[i].fd = -1;

    vlink_named *named = NULL;
    vlink_session *session = NULL;
    vlink_named *draining_named = NULL;
    vlink_session *draining_session = NULL;
    uint64_t draining_until = 0;
    char alias[64] = {0};

    int init_rc = connect_and_resolve(f, bridges, NULL, NULL, &named, &session, alias);
    if (init_rc != VP_OK) {
        free(bridges);
        signal_startup(f, init_rc);
        return NULL;
    }
    atomic_store(&f->alive, 1);
    signal_startup(f, VP_OK);

    uint64_t next_reconnect_ms = 0;
    uint64_t last_ping_ms = fwd_now_ms();
    uint32_t backoff_ms = 250;
    int consecutive_rejects = 0;

    while (!atomic_load(&f->stop_flag)) {
        /* 1. Maintain persistent session + Make-Before-Break hot-swap drain + OS network change */
        int net_ev = atomic_exchange(&f->net_event_flag, 0);
        if (net_ev == 2) {
            backoff_ms = 250;
            next_reconnect_ms = 0; /* Always wake reconnect immediately even if session == NULL */
        }
        /* Reap completed or expired draining_session from prior Make-Before-Break swap */
        if (draining_session) {
            int d_dead = (draining_named && vlink_named_step(draining_named, fwd_now_ms()) != VLINK_OK) ||
                         vlink_session_get_state(draining_session) != VLINK_OPEN ||
                         fwd_now_ms() >= draining_until || net_ev == 2;
            int d_active = 0;
            for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i)
                if (bridges[i].used && bridges[i].on_draining) d_active++;
            if (d_dead || d_active == 0) {
                for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i)
                    if (bridges[i].used && bridges[i].on_draining) bridge_release(&bridges[i]);
                vlink_session_close(draining_session);
                vlink_session_release(draining_session);
                if (draining_named) { vlink_named_close(draining_named); draining_named = NULL; }
                draining_session = NULL;
                draining_until = 0;
                if (!session) atomic_store(&f->alive, 0);
            }
        }
        /* Server sent VLDRAIN (SIGUSR1 hot-swap): move active session to draining_session
         * WITHOUT closing in-flight video/HTTP streams, honoring server's advertised grace_s. */
        if (session && vlink_session_peer_draining(session)) {
            if (draining_session) {
                for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i)
                    if (bridges[i].used && bridges[i].on_draining) bridge_release(&bridges[i]);
                vlink_session_close(draining_session);
                vlink_session_release(draining_session);
                if (draining_named) { vlink_named_close(draining_named); draining_named = NULL; }
            }
            uint16_t grace_s = vlink_session_peer_drain_grace(session);
            if (grace_s < 5u) grace_s = 15u;
            if (grace_s > 60u) grace_s = 60u;
            draining_session = session;
            draining_named = named;
            draining_until = fwd_now_ms() + (uint64_t)grace_s * 1000u;
            for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i)
                if (bridges[i].used && bridges[i].stream) bridges[i].on_draining = 1;
            session = NULL;
            named = NULL;
            alias[0] = '\0';
            consecutive_rejects = 0;
            backoff_ms = 250;
            next_reconnect_ms = 0;
        }
        int named_dead = (named && vlink_named_step(named, fwd_now_ms()) != VLINK_OK);
        if (session && (named_dead || vlink_session_get_state(session) != VLINK_OPEN || consecutive_rejects >= 2 || net_ev == 2)) {
            for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i)
                if (bridges[i].used && !bridges[i].on_draining) bridge_release(&bridges[i]);
            vlink_session_close(session);
            vlink_session_release(session);
            if (named) { vlink_named_close(named); named = NULL; }
            session = NULL;
            alias[0] = '\0';
            consecutive_rejects = 0;
            atomic_store(&f->alive, draining_session ? 1 : 0);
            atomic_store(&f->active_streams, 0);
            next_reconnect_ms = (net_ev == 2) ? 0 : (fwd_now_ms() + backoff_ms);
        }
        if (session) {
            uint64_t now = fwd_now_ms();
            if (net_ev == 1 || (now >= last_ping_ms && (now - last_ping_ms) >= 10000u)) {
                vlink_session_ping(session);
                last_ping_ms = now;
            }
        } else {
            uint64_t now = fwd_now_ms();
            if (now >= next_reconnect_ms) {
                if (connect_and_resolve(f, bridges, draining_session, draining_named, &named, &session, alias) == VP_OK) {
                    atomic_store(&f->alive, 1);
                    last_ping_ms = fwd_now_ms();
                    backoff_ms = 250;
                } else {
                    if (backoff_ms < 2000) backoff_ms *= 2;
                    next_reconnect_ms = fwd_now_ms() + backoff_ms;
                }
            }
        }

        /* 2. Build poll set: wake_pipe[0], listen_fd (high-prio), bulk_listen_fd (low-prio), active TCP fds */
        struct pollfd pfds[3 + VP_FWD_MAX_BRIDGES];
        int map_idx[3 + VP_FWD_MAX_BRIDGES];
        nfds_t nfds = 0;

        pfds[nfds].fd = f->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        map_idx[nfds++] = -1;

        int total_used = 0;
        int active_cnt = 0;
        int bulk_active_cnt = 0;
        int has_work = 0;
        int limit = atomic_load(&f->max_streams);
        if (limit <= 0 || limit > VP_FWD_MAX_BRIDGES) limit = VP_FWD_MAX_BRIDGES;
        int bulk_limit = atomic_load(&f->bulk_max_streams);
        if (bulk_limit <= 0) bulk_limit = 6;
        if (bulk_limit > limit) bulk_limit = limit;

        /* Always poll ALL used slots (0..VP_FWD_MAX_BRIDGES-1) even if max_streams was dynamically reduced! */
        for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i) {
            fwd_bridge *b = &bridges[i];
            if (!b->used) continue;
            total_used++;
            if (b->is_bulk) bulk_active_cnt++;
            active_cnt++;
            short ev = 0;
            if (!b->tcp_eof && b->to_vlink_off == b->to_vlink_len &&
                b->stream && vlink_stream_ready(b->stream)) {
                ev |= POLLIN;
            }
            if (b->to_tcp_off < b->to_tcp_len) {
                ev |= POLLOUT;
                has_work = 1;
            }
            if (b->to_vlink_off < b->to_vlink_len || !b->stream ||
                (b->stream && !vlink_stream_ready(b->stream))) {
                has_work = 1;
            }
            if (ev != 0 && b->fd >= 0) {
                pfds[nfds].fd = b->fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                map_idx[nfds++] = i;
            }
        }
        atomic_store(&f->active_streams, active_cnt);

        if (total_used < limit && session) {
            pfds[nfds].fd = f->listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            map_idx[nfds++] = -2;

            if (f->bulk_listen_fd >= 0 && bulk_active_cnt < bulk_limit) {
                pfds[nfds].fd = f->bulk_listen_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map_idx[nfds++] = -3;
            }
        }

        int wait_ms = has_work ? 1 : (active_cnt > 0 ? 2 : 10);
        int prc = poll(pfds, nfds, wait_ms);
        uint64_t loop_now = fwd_now_ms();
        if (prc > 0) {
            for (nfds_t k = 0; k < nfds; ++k) {
                if (!pfds[k].revents) continue;
                int tag = map_idx[k];
                if (tag == -1) {
                    char drain[32];
                    while (read(f->wake_pipe[0], drain, sizeof drain) > 0) {}
                } else if (tag == -2 || tag == -3) {
                    int is_bulk = (tag == -3) ? 1 : 0;
                    int lfd_cur = is_bulk ? f->bulk_listen_fd : f->listen_fd;
                    for (;;) {
                        if (total_used >= limit) break;
                        if (is_bulk && bulk_active_cnt >= bulk_limit) break;
                        int slot = -1;
                        for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i)
                            if (!bridges[i].used) { slot = i; break; }
                        if (slot < 0) break;
                        int cfd = accept(lfd_cur, NULL, NULL);
                        if (cfd < 0) break;
                        set_nonblock_cloexec(cfd);
                        set_tcp_opts(cfd);
                        fwd_bridge *nb = &bridges[slot];
                        memset(nb, 0, sizeof *nb);
                        nb->used = 1;
                        nb->fd = cfd;
                        nb->is_bulk = is_bulk;
                        nb->last_io_ms = loop_now;
                        nb->queued_since_ms = loop_now;
                        total_used++;
                        if (is_bulk) bulk_active_cnt++;
                    }
                } else {
                    fwd_bridge *b = &bridges[tag];
                    if (!b->used || b->draining) continue;
                    if (pfds[k].revents & (POLLERR | POLLNVAL)) {
                        bridge_abort_local(b, loop_now);
                        continue;
                    }
                    if ((pfds[k].revents & POLLOUT) && b->to_tcp_off < b->to_tcp_len) {
                        ssize_t wn = send(b->fd, b->to_tcp + b->to_tcp_off,
                                          b->to_tcp_len - b->to_tcp_off, VP_SEND_FLAGS);
                        if (wn > 0) {
                            b->last_io_ms = loop_now;
                            b->to_tcp_off += (size_t)wn;
                            if (b->to_tcp_off == b->to_tcp_len) b->to_tcp_off = b->to_tcp_len = 0;
                        } else if (wn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                            bridge_abort_local(b, loop_now);
                            continue;
                        }
                    }
                    if ((pfds[k].revents & (POLLIN | POLLHUP)) && !b->tcp_eof &&
                        b->to_vlink_off == b->to_vlink_len) {
                        ssize_t rn = recv(b->fd, b->to_vlink, sizeof b->to_vlink, 0);
                        if (rn > 0) {
                            b->last_io_ms = loop_now;
                            b->to_vlink_off = 0;
                            b->to_vlink_len = (size_t)rn;
                        } else if (rn == 0) {
                            b->tcp_eof = 1;
                        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                            bridge_abort_local(b, loop_now);
                            continue;
                        }
                    }
                }
            }
        }

        /* 3. Pump vlink node & all virtual streams (both active session and Make-Before-Break draining_session!) */
        if (session || draining_session) {
            if (vlink_poll(f->node, 0) < 0) continue;
            uint64_t pump_now = fwd_now_ms();

            for (int prio_pass = 0; prio_pass < 2; ++prio_pass)
            for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i) {
                fwd_bridge *b = &bridges[i];
                if (!b->used || b->is_bulk != prio_pass) continue;

                /* Reap stale queued (!b->stream) or idle Keep-Alive bridges (>15s with empty buffers) */
                if (!b->stream && pump_now >= b->queued_since_ms &&
                    (pump_now - b->queued_since_ms) >= 15000u) {
                    bridge_release(b);
                    continue;
                }
                if (!b->stream && !session) continue; /* Queued new conn waits for replacement session */
                if (b->stream && b->to_vlink_off == b->to_vlink_len &&
                    b->to_tcp_off == b->to_tcp_len &&
                    pump_now >= b->last_io_ms && (pump_now - b->last_io_ms) >= 15000u) {
                    bridge_abort_local(b, pump_now);
                    continue;
                }

                /* Open virtual stream if still pending in queue */
                if (!b->stream) {
                    const char *oerr = vlink_stream_open(session, alias, &b->stream);
                    if (oerr) {
                        if (strcmp(oerr, "busy") == 0) {
                            uint64_t waited = (pump_now >= b->queued_since_ms) ? (pump_now - b->queued_since_ms) : 0;
                            uint64_t min_idle = (waited >= 500u) ? 500u : 1500u;
                            if (evict_idle_bridge(bridges, pump_now, min_idle)) {
                                (void)vlink_poll(f->node, 0);
                            }
                        } else {
                            bridge_release(b);
                        }
                        continue;
                    }
                    vlink_stream_set_priority(b->stream, b->is_bulk ? 1u : 4u);
                    b->last_io_ms = pump_now;
                }
                if (!vlink_stream_ready(b->stream)) {
                    if (vlink_stream_eof(b->stream)) {
                        if (!b->stream_ready_seen && !b->on_draining) consecutive_rejects++;
                        bridge_release(b);
                    }
                    continue;
                }
                if (!b->stream_ready_seen) {
                    b->stream_ready_seen = 1;
                    if (!b->on_draining) consecutive_rejects = 0;
                }

                /* Flush local TCP -> vlink stream (loop until empty or busy) */
                while (b->to_vlink_off < b->to_vlink_len) {
                    size_t avail = b->to_vlink_len - b->to_vlink_off;
                    size_t chunk = avail > 8192 ? 8192 : avail;
                    const char *werr = vlink_stream_write(b->stream, b->to_vlink + b->to_vlink_off, chunk);
                    if (!werr) {
                        b->last_io_ms = pump_now;
                        b->to_vlink_off += chunk;
                        if (b->to_vlink_off == b->to_vlink_len) b->to_vlink_off = b->to_vlink_len = 0;
                    } else if (strcmp(werr, "busy") == 0) {
                        break;
                    } else {
                        bridge_abort_local(b, pump_now);
                        break;
                    }
                }
                if (!b->used || b->draining) continue;

                if (b->tcp_eof && b->to_vlink_off == b->to_vlink_len && !b->stream_closed) {
                    (void)vlink_stream_close(b->stream);
                    b->stream_closed = 1;
                }

                /* Pump vlink stream -> local TCP (loop up to 256 KiB per tick; only mark stream_eof when read == 0!) */
                for (int burst = 0; burst < 16 && b->to_tcp_off == b->to_tcp_len && !b->stream_eof; ++burst) {
                    size_t r = vlink_stream_read(b->stream, b->to_tcp, sizeof b->to_tcp);
                    if (r == 0) {
                        if (vlink_stream_eof(b->stream)) b->stream_eof = 1;
                        break;
                    }
                    b->last_io_ms = pump_now;
                    b->to_tcp_off = 0;
                    b->to_tcp_len = r;
                    ssize_t wn = send(b->fd, b->to_tcp, b->to_tcp_len, VP_SEND_FLAGS);
                    if (wn > 0) {
                        b->to_tcp_off = (size_t)wn;
                        if (b->to_tcp_off == b->to_tcp_len) b->to_tcp_off = b->to_tcp_len = 0;
                        else break; /* Partial write -> wait for POLLOUT */
                    } else if (wn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                        break; /* Buffered in to_tcp -> wait for POLLOUT */
                    } else {
                        bridge_abort_local(b, pump_now);
                        break;
                    }
                }
                if (!b->used || b->draining) continue;

                /* Half-close & clean teardown ONLY after vlink_stream_read() truly drained to 0 + to_tcp flushed */
                if (b->stream_eof && b->to_tcp_off == b->to_tcp_len && !b->tcp_shut_wr) {
                    (void)shutdown(b->fd, SHUT_WR);
                    b->tcp_shut_wr = 1;
                }
                if (b->stream_eof && b->to_tcp_off == b->to_tcp_len &&
                    (b->stream_closed || b->tcp_eof)) {
                    bridge_release(b);
                }
            }
            (void)vlink_poll(f->node, 0);
        }
    }

    for (int i = 0; i < VP_FWD_MAX_BRIDGES; ++i) bridge_release(&bridges[i]);
    free(bridges);
    if (draining_session) {
        vlink_session_close(draining_session);
        vlink_session_release(draining_session);
    }
    if (draining_named) vlink_named_close(draining_named);
    if (session) {
        vlink_session_close(session);
        vlink_session_release(session);
    }
    if (named) vlink_named_close(named);
    atomic_store(&f->alive, 0);
    atomic_store(&f->active_streams, 0);
    return NULL;
}

static int start_forwarder_internal(const char *home, const char *host, uint16_t port,
                                    const char *relay_id, const char *gateway,
                                    const char *entry_route, const char *service,
                                    uint16_t preferred_local_port,
                                    vp_forwarder **out, uint16_t *actual_local_port) {
    if (!out || !actual_local_port) return VP_INVALID;
    *out = NULL;
    *actual_local_port = 0;
    if (!home || !*home || !host || !*host || strnlen(host, 254) > 253 || !port ||
        !gateway || !vlink_service_key_valid(gateway) ||
        !service || !vlink_service_name_valid(service)) {
        return VP_INVALID;
    }
    if (relay_id) {
        if (!vlink_service_key_valid(relay_id) || !entry_route || !vlink_service_name_valid(entry_route))
            return VP_INVALID;
    }
    if (!vp_enrolled_home(home)) return VP_STORAGE;

    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.identity_home = home;
    /* Bind dual-stack "::" so a single vlink_node dials BOTH IPv6 (direct global IPv6!) and IPv4
     * over UDP + TCP; fall back gracefully to IPv4-only if the host kernel disables IPv6. */
    opts.config.bind_addr = "::";
    vlink_node *node = NULL;
    if (vlink_open(&opts, &node) != VLINK_OK || !node) {
        opts.config.bind_addr = "0.0.0.0";
        if (vlink_open(&opts, &node) != VLINK_OK || !node) return VP_STORAGE;
    }

    uint16_t bound = 0, bulk_bound = 0;
    int lfd = bind_loopback_listener(preferred_local_port, &bound);
    if (lfd < 0) {
        vlink_node_close(node);
        return VP_CONNECTION;
    }
    int blfd = bind_loopback_listener(0, &bulk_bound);
    if (blfd < 0) {
        close(lfd);
        vlink_node_close(node);
        return VP_CONNECTION;
    }

    vp_forwarder *f = (vp_forwarder *)calloc(1, sizeof *f);
    if (!f) {
        close(blfd);
        close(lfd);
        vlink_node_close(node);
        return VP_STORAGE;
    }
    if (pipe(f->wake_pipe) != 0) {
        free(f);
        close(blfd);
        close(lfd);
        vlink_node_close(node);
        return VP_STORAGE;
    }
    set_nonblock_cloexec(f->wake_pipe[0]);
    set_nonblock_cloexec(f->wake_pipe[1]);

    snprintf(f->host, sizeof f->host, "%s", host);
    snprintf(f->gateway, sizeof f->gateway, "%s", gateway);
    snprintf(f->service, sizeof f->service, "%s", service);
    if (relay_id) {
        f->via_relay = 1;
        snprintf(f->relay_id, sizeof f->relay_id, "%s", relay_id);
        snprintf(f->entry_route, sizeof f->entry_route, "%s", entry_route);
    }
    f->remote_port = port;
    f->local_port = bound;
    f->bulk_port = bulk_bound;
    f->listen_fd = lfd;
    f->bulk_listen_fd = blfd;
    f->node = node;
    pthread_mutex_init(&f->mu, NULL);
    pthread_cond_init(&f->cv, NULL);
    atomic_init(&f->stop_flag, 0);
    atomic_init(&f->alive, 0);
    atomic_init(&f->active_streams, 0);
    atomic_init(&f->max_streams, VP_FWD_MAX_BRIDGES);
    atomic_init(&f->bulk_max_streams, 6);
    atomic_init(&f->net_event_flag, 0);

    if (pthread_create(&f->thread, NULL, forwarder_thread, f) != 0) {
        close(f->wake_pipe[0]);
        close(f->wake_pipe[1]);
        close(blfd);
        close(lfd);
        vlink_node_close(node);
        pthread_mutex_destroy(&f->mu);
        pthread_cond_destroy(&f->cv);
        free(f);
        return VP_CONNECTION;
    }

    pthread_mutex_lock(&f->mu);
    while (!f->startup_done) pthread_cond_wait(&f->cv, &f->mu);
    int rc = f->startup_rc;
    pthread_mutex_unlock(&f->mu);

    if (rc != VP_OK) {
        vp_forwarder_stop(f);
        return rc;
    }
    *out = f;
    *actual_local_port = bound;
    return VP_OK;
}

int vp_forwarder_start(const char *home, const char *host, uint16_t port,
                       const char *gateway, const char *service,
                       uint16_t preferred_local_port,
                       vp_forwarder **out, uint16_t *actual_local_port) {
    return start_forwarder_internal(home, host, port, NULL, gateway, NULL, service,
                                    preferred_local_port, out, actual_local_port);
}

int vp_forwarder_start_via_relay(const char *home, const char *relay_host, uint16_t relay_port,
                                 const char *relay_id, const char *gateway,
                                 const char *entry_route, const char *service,
                                 uint16_t preferred_local_port,
                                 vp_forwarder **out, uint16_t *actual_local_port) {
    if (!relay_id || !*relay_id || !entry_route || !*entry_route ||
        !gateway || strcmp(relay_id, gateway) == 0) {
        if (out) *out = NULL;
        if (actual_local_port) *actual_local_port = 0;
        return VP_INVALID;
    }
    return start_forwarder_internal(home, relay_host, relay_port, relay_id, gateway, entry_route,
                                    service, preferred_local_port, out, actual_local_port);
}

void vp_forwarder_set_max_streams(vp_forwarder *f, int max_streams) {
    if (!f) return;
    if (max_streams <= 0 || max_streams > VP_FWD_MAX_BRIDGES) max_streams = VP_FWD_MAX_BRIDGES;
    atomic_store(&f->max_streams, max_streams);
}

void vp_forwarder_set_bulk_max_streams(vp_forwarder *f, int bulk_max_streams) {
    if (!f) return;
    if (bulk_max_streams <= 0) bulk_max_streams = 6;
    if (bulk_max_streams > VP_FWD_MAX_BRIDGES) bulk_max_streams = VP_FWD_MAX_BRIDGES;
    atomic_store(&f->bulk_max_streams, bulk_max_streams);
}

void vp_forwarder_notify_network_change(vp_forwarder *f, int force_reconnect) {
    if (!f) return;
    int flag = force_reconnect ? 2 : 1;
    int cur = atomic_load(&f->net_event_flag);
    while (cur < flag && !atomic_compare_exchange_weak(&f->net_event_flag, &cur, flag)) {}
    char b = 2;
    (void)write(f->wake_pipe[1], &b, 1);
}

void vp_forwarder_stop(vp_forwarder *f) {
    if (!f) return;
    atomic_store(&f->stop_flag, 1);
    char b = 1;
    (void)write(f->wake_pipe[1], &b, 1);
    pthread_join(f->thread, NULL);
    close(f->wake_pipe[0]);
    close(f->wake_pipe[1]);
    if (f->listen_fd >= 0) close(f->listen_fd);
    if (f->bulk_listen_fd >= 0) close(f->bulk_listen_fd);
    if (f->node) vlink_node_close(f->node);
    pthread_mutex_destroy(&f->mu);
    pthread_cond_destroy(&f->cv);
    free(f);
}

int vp_forwarder_is_alive(const vp_forwarder *f) {
    return f ? atomic_load(&f->alive) : 0;
}

int vp_forwarder_active_streams(const vp_forwarder *f) {
    return f ? atomic_load(&f->active_streams) : 0;
}

uint16_t vp_forwarder_port(const vp_forwarder *f) {
    return f ? f->local_port : 0;
}

uint16_t vp_forwarder_bulk_port(const vp_forwarder *f) {
    return f ? f->bulk_port : 0;
}
