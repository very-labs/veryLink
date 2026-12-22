/* Loopback-only named relay. One registration and at most one bridge per carrier. */
#define _POSIX_C_SOURCE 200809L
#include <vlink/race.h>
#include <vlink/service.h>
#include "wire.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "platform/vlink_os.h"

#ifndef VLINK_RELAY_MAX_RULES
#define VLINK_RELAY_MAX_RULES 256
#endif
#ifndef VLINK_RELAY_MAX_CLIENTS
#define VLINK_RELAY_MAX_CLIENTS 64
#endif
#ifndef VLINK_RELAY_QUEUE
#define VLINK_RELAY_QUEUE 8
#endif
#ifndef VLINK_RELAY_WAIT_MS
#define VLINK_RELAY_WAIT_MS 10000
#endif

enum {
    DEFAULT_MAX_RULES = VLINK_RELAY_MAX_RULES,
    DEFAULT_MAX_CLIENTS = VLINK_RELAY_MAX_CLIENTS,
    DEFAULT_MAX_POOL_PER_ROUTE = 8,
    QUEUE = VLINK_RELAY_QUEUE,
    WAIT_MS = VLINK_RELAY_WAIT_MS
};
typedef struct { char name[96], publisher[65], caller[65]; } rule;
static size_t MAX_RULES = DEFAULT_MAX_RULES;
static size_t MAX_CLIENTS = DEFAULT_MAX_CLIENTS;
static size_t MAX_POOL_PER_ROUTE = DEFAULT_MAX_POOL_PER_ROUTE;
static rule *rules;
static size_t nrules;
static uint32_t ttl = 60;
static volatile sig_atomic_t stopping;
static volatile sig_atomic_t draining;
static volatile sig_atomic_t reload_requested;
#ifndef _WIN32
static void request_reload(int signo) { (void)signo; reload_requested = 1; }
#endif
#ifdef VLINK_HOME_REGISTRATION
static uint16_t gateway_port;
static vlink_node *gateway_node;
static volatile sig_atomic_t prepare;
static int staging;
static int managed;
static volatile sig_atomic_t promote;
#ifndef _WIN32
static void request_prepare(int signo) { (void)signo; prepare = 1; }
static void request_promote(int signo) { (void)signo; promote = 1; }
#endif

/* The Windows supervisor owns the public sockets and the write end of
 * this pipe. Never translate a Windows process ID into a POSIX signal. */
static void supervisor_step(void) {
    char op;
#ifdef _WIN32
    /* WSAPoll only accepts sockets. The supervisor passes a synchronous
     * anonymous stdin pipe with a single reader. Never block lease renewal. */
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD available = 0, got = 0;
    if (!PeekNamedPipe(input, NULL, 0, NULL, &available, NULL)) {
        draining = 1;
        return;
    }
    if (!available) return;
    if (!ReadFile(input, &op, 1, &got, NULL) || got != 1) {
#else
    struct pollfd control = {STDIN_FILENO, POLLIN, 0};
    int rc = poll(&control, 1, 0);
    if (!rc || (rc < 0 && errno == EINTR)) return;
    if (rc < 0 || !(control.revents & POLLIN) || read(STDIN_FILENO, &op, 1) != 1) {
#endif
        draining = 1;
    } else if (op == 'P') prepare = 1;
    else if (op == 'D') draining = 1;
}
#endif

typedef struct client client;
struct client {
    vlink_session *session;
    char id[65];
    uint64_t connected;
    vlink_service_lease registration;
    client *other;
    uint64_t opening, deadline, confirm_by;
    uint8_t route[12];
    vl_msg last, response, pending[QUEUE];
    size_t count;
    uint64_t blocked;
    int drain_sent;
};
static client *clients;
static uint64_t serial, now;
static uint64_t expired, stalled, retired_tx, retired_rx, report_at;
static uint32_t metrics_seconds;

static void report_relay(void) {
    if (!metrics_seconds || now < report_at) return;
    report_at = now + metrics_seconds * 1000ULL;
    uint64_t tx = retired_tx, rx = retired_rx, max_rtt = 0;
    unsigned sessions = 0, registrations = 0, bridges = 0;
    for (size_t i = 0; i < MAX_CLIENTS; ++i) {
        client *c = &clients[i];
        if (!c->session) continue;
        ++sessions;
        if (c->registration.token) {
            ++registrations;
            if (c->other && !c->deadline && !c->confirm_by) ++bridges;
        }
        vlink_stats stats = {0};
        vlink_session_stats(c->session, &stats);
        tx += stats.bytes_sent;
        rx += stats.bytes_received;
        if (stats.srtt_ms > max_rtt) max_rtt = stats.srtt_ms;
    }
    fprintf(stderr, "{\"component\":\"vlink-relay\",\"sessions\":%u,\"registrations\":%u,\"bridges\":%u,"
            "\"expired\":%" PRIu64 ",\"handshake_timeouts\":%" PRIu64 ",\"max_srtt_ms\":%" PRIu64
            ",\"tx_bytes\":%" PRIu64 ",\"rx_bytes\":%" PRIu64 "}\n",
            sessions, registrations, bridges, expired, stalled, max_rtt, tx, rx);
}

static int policy_line_into(char *line, rule *dst, size_t *dst_count) {
    char *name = strtok(line, " \t\r");
    if (!name || *name == '#') return 1;
    char *pub = strtok(NULL, " \t\r"), *caller = strtok(NULL, " \t\r");
    int caller_ok = caller && (!strcmp(caller, "*") || vl_valid_id(caller));
    if (!pub || !caller_ok || strtok(NULL, " \t\r") || *dst_count == MAX_RULES ||
        !vl_valid_name(name) || !vl_valid_id(pub) || !strcmp(pub, caller)) return 0;
    size_t prefix = (size_t)(strrchr(name, '/') + 1 - name);
    for (size_t i = 0; i < *dst_count; ++i)
        if (!strncmp(name, dst[i].name, prefix) && strcmp(pub, dst[i].publisher)) return 0;
    rule *r = &dst[(*dst_count)++];
    strcpy(r->name, name);
    strcpy(r->publisher, pub);
    strcpy(r->caller, caller);
    return 1;
}

/* Atomic policy loader: parses into a temporary table and swaps ONLY if 100% valid,
 * preserving all active bridges and old rules on any syntax or I/O error. */
static int load_policy(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    rule *tmp_rules = calloc(MAX_RULES, sizeof(rule));
    if (!tmp_rules) { fclose(fp); return 0; }
    size_t tmp_n = 0;
    char line[512];
    size_t n = 0;
    int ch, ok = 1;
    while ((ch = fgetc(fp)) != EOF) {
        if (ch == '\n') {
            line[n] = 0;
            if (!policy_line_into(line, tmp_rules, &tmp_n)) { ok = 0; break; }
            n = 0;
        } else if (!ch || n == sizeof line - 1) { ok = 0; break; }
        else line[n++] = (char)ch;
    }
    line[n] = 0;
    ok = ok && !ferror(fp) && (!n || policy_line_into(line, tmp_rules, &tmp_n)) && tmp_n;
    fclose(fp);
    if (!ok) { free(tmp_rules); return 0; }
    memcpy(rules, tmp_rules, tmp_n * sizeof(rule));
    if (tmp_n < MAX_RULES) memset(rules + tmp_n, 0, (MAX_RULES - tmp_n) * sizeof(rule));
    nrules = tmp_n;
    free(tmp_rules);
    return 1;
}

static int allowed(const char *name, const char *pub, const char *caller) {
    if (caller && !strcmp(pub, caller)) return 0; /* Never allow self-bridge via wildcard "*" */
    for (size_t i = 0; i < nrules; ++i) {
        const rule *r = &rules[i];
        if (!strcmp(r->name, name) && !strcmp(r->publisher, pub) &&
            (!caller || !strcmp(r->caller, "*") || !strcmp(r->caller, caller))) return 1;
    }
    return 0;
}

static int random_nonzero(void *dst, size_t len) {
#ifdef _WIN32
    if (vl_random_bytes(dst, len)) return 0;
#else
    static int urandom_fd = -1;
    if (urandom_fd < 0) urandom_fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (urandom_fd < 0) return 0;
    uint8_t *p = dst;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(urandom_fd, p + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (!n) return 0;
        got += (size_t)n;
    }
#endif
    for (size_t i = 0; i < len; ++i) if (((uint8_t *)dst)[i]) return 1;
    return 0;
}

static int tcp_active(vlink_session *s) {
    for (int i = 0; i < vlink_session_path_count(s); ++i) {
        vlink_path_snapshot p;
        if (!vlink_session_path_snapshot(s, i, &p) && p.active && p.validated &&
            p.id == VLINK_PATH_TCP_ID) return 1;
    }
    return 0;
}

static void accept_peer(void *ctx, vlink_session *s) {
    (void)ctx;
    vlink_peer peer;
    char id[65];
    if (!vlink_session_peer(s, &peer) && !vlink_peer_device_id(&peer, id) && tcp_active(s) &&
        !vlink_session_enable_messages(s)) {
        for (size_t i = 0; i < MAX_CLIENTS; ++i) {
            client *c = &clients[i];
            if (c->session) continue;
            if (vlink_session_retain(s)) break;
            c->session = s;
            strcpy(c->id, id);
            c->connected = ++serial;
            return;
        }
    }
    vlink_session_close(s);
}

/* Preserve CLOSE before a later OFFER, even if the outer carrier stalls. */
static void send_control(client *c, vl_msg msg) {
    if (!c->count) {
        int rc = vl_send(c->session, &msg);
        if (!rc) return;
        if (rc < 0) { vlink_session_close(c->session); return; }
        c->blocked = now + WAIT_MS;
    }
    if (c->count == QUEUE) vlink_session_close(c->session);
    else c->pending[c->count++] = msg;
}

static void reply(client *c, uint8_t type) {
    vl_msg m = {.type = type, .request = c->last.request};
    if (type == VL_LEASE) {
        m.lease = c->registration.token;
        m.generation = c->registration.generation;
        m.ttl = ttl;
    } else if (type == VL_GO) memcpy(m.route, c->route, sizeof m.route);
    else if (type == VL_UNREGISTER) m = c->last;
    c->response = m;
    send_control(c, m);
}

/* The registered leg is always the publisher. An OPEN waiting for GO has
 * not learned the route yet, so only the publisher can receive CLOSE then. */
static void unlink_pair(client *c, client *initiator) {
    if (!c->other) return;
    client *b = c->registration.token ? c : c->other, *a = b->other;
    vl_msg m = {.type = VL_CLOSE, .request = a->opening};
    memcpy(m.route, a->route, sizeof m.route);
    vlink_relay_stop(a->session);
    if (b != initiator) send_control(b, m);
    if (a->deadline && a != initiator) {
        vl_msg unavail = {.type = VL_UNAVAILABLE, .request = a->opening};
        a->response = unavail;
        send_control(a, unavail);
    } else {
        a->response = (vl_msg){.type = VL_UNAVAILABLE, .request = a->opening};
        if (a != initiator) send_control(a, m);
    }
    a->other = b->other = NULL;
    a->deadline = b->deadline = 0;
    b->confirm_by = 0;
    /* If SIGHUP rotated/removed this route while bridged, retire the publisher now. */
    if (b->registration.token && !allowed(b->registration.service.name, b->id, NULL)) {
        vlink_service_release(&b->registration, b->registration.token, b->registration.generation);
        if (b->response.type == VL_LEASE)
            b->response = (vl_msg){.type = VL_UNAVAILABLE, .request = b->last.request};
    }
}

static void unregister_peer(client *c) {
#ifdef VLINK_HOME_REGISTRATION
    /* The reverse listener belongs to this session. Retire both on expiry. */
    if (gateway_port && c->registration.token) vlink_session_close(c->session);
#endif
    unlink_pair(c, NULL);
    vlink_service_release(&c->registration, c->registration.token, c->registration.generation);
    if (c->response.type == VL_LEASE)
        c->response = (vl_msg){.type = VL_UNAVAILABLE, .request = c->last.request};
}

static client *lookup(const char *name) {
    for (size_t i = 0; i < MAX_CLIENTS; ++i)
        if (vlink_service_live(&clients[i].registration, now) &&
            !strcmp(clients[i].registration.service.name, name)) return &clients[i];
    return NULL;
}

static client *lookup_idle(const char *name, const char *pub) {
    for (size_t i = 0; i < MAX_CLIENTS; ++i) {
        if (!clients[i].session || clients[i].other) continue;
        if (!vlink_service_live(&clients[i].registration, now)) continue;
        if (strcmp(clients[i].registration.service.name, name) != 0) continue;
        if (pub && strcmp(clients[i].id, pub) != 0) continue;
        if (vlink_session_get_state(clients[i].session) != VLINK_OPEN) continue;
        return &clients[i];
    }
    return NULL;
}

static void register_peer(client *c, const char *name) {
    if (draining) { reply(c, VL_UNAVAILABLE); return; }
    if (!allowed(name, c->id, NULL)) { reply(c, VL_UNAVAILABLE); return; }
    if (c->registration.token || c->other) { reply(c, VL_BUSY); return; }
#ifdef VLINK_HOME_REGISTRATION
    if (gateway_port && lookup(name)) { reply(c, VL_BUSY); return; }
#endif
    /* Multi-client standby pooling: allow up to MAX_POOL_PER_ROUTE concurrent registrations
     * from the SAME publisher on the SAME route, and NEVER kick an actively bridged session! */
    size_t route_count = 0;
    client *oldest_idle = NULL;
    for (size_t i = 0; i < MAX_CLIENTS; ++i) {
        if (!vlink_service_live(&clients[i].registration, now)) continue;
        if (strcmp(clients[i].registration.service.name, name) != 0) continue;
        if (strcmp(clients[i].id, c->id) != 0) {
            if (!allowed(name, clients[i].id, NULL)) {
                /* Stale publisher left over from SIGHUP rotation: evict if idle, don't block new owner */
                if (!clients[i].other) unregister_peer(&clients[i]);
                continue;
            }
            /* Another publisher owns this route */
            reply(c, VL_UNAVAILABLE);
            return;
        }
        route_count++;
        if (!clients[i].other && (!oldest_idle || clients[i].connected < oldest_idle->connected))
            oldest_idle = &clients[i];
    }
    uint64_t lease;
    vlink_service_id id;
    vlink_service_lease next = c->registration;
    if (!random_nonzero(&lease, sizeof lease) ||
        !vlink_service_id_init(&id, name, c->id) ||
        !vlink_service_grant(&next, &id, lease, ++serial, now, ttl)) {
        reply(c, VL_UNAVAILABLE);
        return;
    }
    if (route_count >= MAX_POOL_PER_ROUTE) {
        if (!oldest_idle) { reply(c, VL_BUSY); return; }
        unregister_peer(oldest_idle);
        vlink_session_close(oldest_idle->session);
    }
#ifdef VLINK_HOME_REGISTRATION
    if (gateway_port) {
        uint16_t actual = 0;
        if (vlink_forward_listen(gateway_node, c->session, "127.0.0.1", staging ? 0 : gateway_port, "home-tls", &actual)) {
            reply(c, VL_UNAVAILABLE);
            return;
        }
        if (staging) {
            staging = 2; /* This particular lease is the one being probed. */
            printf("PROBE %u\n", (unsigned)actual);
        }
        else puts("ONLINE");
        fflush(stdout);
    }
#endif
    c->registration = next;
    reply(c, VL_LEASE);
}

static void offer(client *a, const vl_msg *m) {
    if (draining) { reply(a, VL_UNAVAILABLE); return; }
    if (a->registration.token) { reply(a, VL_BUSY); return; }
    client *b = lookup_idle(m->name, m->peer);
    if (!b) {
        /* Distinguish "no publisher registered" vs "all standby slots currently bridged" */
        client *any = lookup(m->name);
        if (any && !strcmp(any->id, m->peer) && allowed(m->name, any->id, a->id))
            reply(a, VL_BUSY);
        else
            reply(a, VL_UNAVAILABLE);
        return;
    }
    if (!allowed(m->name, b->id, a->id)) { reply(a, VL_UNAVAILABLE); return; }
    vl_msg out = {.type = VL_OFFER, .request = m->request};
    if (!random_nonzero(out.route, sizeof out.route)) { reply(a, VL_UNAVAILABLE); return; }
    strcpy(out.name, b->registration.service.name);
    strcpy(out.peer, a->id);
    a->other = b;
    b->other = a;
    a->opening = b->opening = m->request;
    a->deadline = b->deadline = now + WAIT_MS;
    memcpy(a->route, out.route, sizeof out.route);
    memcpy(b->route, out.route, sizeof out.route);
    send_control(b, out);
}

static void route_message(client *c, const vl_msg *m) {
    if (!c->other || c->opening != m->request || memcmp(c->route, m->route, sizeof c->route)) return;
    if (m->type == VL_CLOSE || m->type == VL_CANCEL) { unlink_pair(c, c); return; }
    if (m->type == VL_ESTABLISHED) {
        if (c->registration.token && !c->deadline) c->confirm_by = 0;
        return;
    }
    if (!c->registration.token || !c->deadline) return;
    client *a = c->other;
    if (m->type == VL_REJECT) { unlink_pair(c, c); return; }
    if (m->type != VL_READY) return;
    if (!allowed(c->registration.service.name, c->id, a->id) ||
        vlink_relay_bridge(a->session, a->id, c->session, c->id, c->route)) {
        unlink_pair(c, NULL);
        return;
    }
    a->deadline = c->deadline = 0;
    c->confirm_by = now + WAIT_MS + 1000;
    reply(a, VL_GO);
}

static void handle(client *c, const vl_msg *m) {
#ifdef VLINK_HOME_REGISTRATION
    if (gateway_port && m->type != VL_REGISTER && m->type != VL_RENEW && m->type != VL_UNREGISTER) {
        vlink_session_close(c->session);
        return;
    }
#endif
    if (m->type == VL_READY || m->type == VL_REJECT || m->type == VL_CANCEL ||
        m->type == VL_CLOSE || m->type == VL_ESTABLISHED) {
        route_message(c, m);
        return;
    }
    const vl_msg *prev = &c->last;
    if (!m->request || m->request < prev->request ||
        (m->request == prev->request && (prev->type != m->type || strcmp(prev->name, m->name) ||
         strcmp(prev->peer, m->peer) || prev->lease != m->lease || prev->generation != m->generation))) {
        send_control(c, (vl_msg){.type = VL_PROTOCOL, .request = m->request});
        return;
    }
    if (m->request == prev->request) {
        if (c->response.type) send_control(c, c->response);
        return;
    }
    if (c->other && !c->registration.token) {
        send_control(c, (vl_msg){.type = VL_BUSY, .request = m->request});
        return;
    }
    c->last = *m;
    c->response = (vl_msg){0};
    switch (m->type) {
    case VL_REGISTER: register_peer(c, m->name); break;
    case VL_OPEN: offer(c, m); break;
    case VL_RENEW:
        if (!c->other && c->registration.token && !allowed(c->registration.service.name, c->id, NULL)) {
            unregister_peer(c);
            reply(c, VL_UNAVAILABLE);
        } else {
            reply(c, vlink_service_renew(&c->registration, m->lease, m->generation, now, ttl)
                         ? VL_LEASE : VL_UNAVAILABLE);
        }
        break;
    case VL_UNREGISTER:
        if (!c->registration.token || c->registration.token != m->lease ||
            c->registration.generation != m->generation) reply(c, VL_UNAVAILABLE);
        else { unregister_peer(c); reply(c, VL_UNREGISTER); }
        break;
    default: reply(c, VL_PROTOCOL); break;
    }
}

static void maintain(client *c) {
    if (vlink_session_get_state(c->session) != VLINK_OPEN || (c->count && now >= c->blocked)) {
        vlink_stats stats = {0};
        vlink_session_stats(c->session, &stats);
        retired_tx += stats.bytes_sent;
        retired_rx += stats.bytes_received;
        unlink_pair(c, c);
        vlink_session_close(c->session);
        vlink_session_release(c->session);
        *c = (client){0};
    } else if (c->registration.token && !vlink_service_live(&c->registration, now)) {
        ++expired;
        unregister_peer(c);
    } else if ((c->deadline && now >= c->deadline) || (c->confirm_by && now >= c->confirm_by)) {
        ++stalled;
        unlink_pair(c, NULL);
    }
}

static void process(client *c) {
    while (c->count) {
        int rc = vl_send(c->session, c->pending);
        if (rc < 0) vlink_session_close(c->session);
        if (rc) return;
        --c->count;
        memmove(c->pending, c->pending + 1, c->count * sizeof(vl_msg));
        if (c->count) c->blocked = now + WAIT_MS;
    }
    for (int i = 0; i < QUEUE && !c->count && vlink_session_get_state(c->session) == VLINK_OPEN; ++i) {
        vl_msg m = {0};
        int rc = vl_recv(c->session, &m);
        if (rc < 0) vlink_session_close(c->session);
        if (rc) break;
        handle(c, &m);
    }
}

static void stop(int signo) { (void)signo; stopping = 1; }
#ifndef _WIN32
static void start_drain(int signo) { (void)signo; draining = 1; }
#endif

static uint32_t number(const char *arg, uint32_t max) {
    if (!*arg || arg[strspn(arg, "0123456789")]) return 0;
    unsigned long value = strtoul(arg, NULL, 10);
    return value <= max ? (uint32_t)value : 0;
}

int main(int argc, char **argv) {
    uint32_t port;
    const char *interval = getenv("VLINK_METRICS_SECONDS");
    if (interval && !(metrics_seconds = number(interval, 86400))) return 2;
    const char *bind_addr = "127.0.0.1";
    int reuse_port = 0;
#ifdef VLINK_HOME_REGISTRATION
    if (argc >= 2 && !strcmp(argv[argc - 1], "--managed-gateway")) {
        managed = 1;
        --argc;
        if (argc < 6 || argc > 7 || strcmp(argv[3], "--gateway")) return 2;
    }
#endif
    /* Optional trailing flags: --reuse-port, --bind <IP>, --max-clients <N>,
     * --max-rules <N>, --max-pool-per-route <N> */
    for (;;) {
        if (argc >= 2 && !strcmp(argv[argc - 1], "--reuse-port")) {
            reuse_port = 1;
            argc -= 1;
        } else if (argc >= 3 && !strcmp(argv[argc - 2], "--bind")) {
            bind_addr = argv[argc - 1];
            argc -= 2;
        } else if (argc >= 3 && !strcmp(argv[argc - 2], "--max-clients")) {
            uint32_t v = number(argv[argc - 1], 16384);
            if (v < 2) { fprintf(stderr, "invalid --max-clients (2..16384)\n"); return 2; }
            MAX_CLIENTS = v;
            argc -= 2;
        } else if (argc >= 3 && !strcmp(argv[argc - 2], "--max-rules")) {
            uint32_t v = number(argv[argc - 1], 65536);
            if (!v) { fprintf(stderr, "invalid --max-rules (1..65536)\n"); return 2; }
            MAX_RULES = v;
            argc -= 2;
        } else if (argc >= 3 && !strcmp(argv[argc - 2], "--max-pool-per-route")) {
            uint32_t v = number(argv[argc - 1], 16384);
            if (!v) { fprintf(stderr, "invalid --max-pool-per-route (1..16384)\n"); return 2; }
            MAX_POOL_PER_ROUTE = v;
            argc -= 2;
        } else {
            break;
        }
    }
    if (MAX_POOL_PER_ROUTE > MAX_CLIENTS) MAX_POOL_PER_ROUTE = MAX_CLIENTS;
    rules = calloc(MAX_RULES, sizeof(rule));
    clients = calloc(MAX_CLIENTS, sizeof(client));
    if (!rules || !clients) {
        free(rules);
        free(clients);
        fprintf(stderr, "out of memory\n");
        return 1;
    }
#ifdef VLINK_HOME_REGISTRATION
    if (argc >= 4 && !strcmp(argv[3], "--gateway")) {
        if ((argc != 6 && argc != 7) || !*argv[1] || !(port = number(argv[2], 65535)) ||
            !vl_valid_id(argv[4]) || !(gateway_port = (uint16_t)number(argv[5], 65535)) ||
            gateway_port == port || (argc == 7 && (ttl = number(argv[6], 86400)) < 3)) {
            fprintf(stderr, "usage: vlink-relay HOME PORT --gateway NAS_ID ENTRY_PORT [TTL_SECONDS] [--bind ADDR]\n");
            return 2;
        }
        strcpy(rules[0].name, "home/router/tls");
        strcpy(rules[0].publisher, argv[4]);
        nrules = 1;
    } else
#endif
    {
        if ((argc != 4 && argc != 5) || !*argv[1] || !(port = number(argv[2], 65535)) ||
            (argc == 5 && !(ttl = number(argv[4], 86400)))) {
            fprintf(stderr, "usage: vlink-relay HOME PORT POLICY [TTL_SECONDS] [--bind ADDR]\n");
            return 2;
        }
        if (!load_policy(argv[3])) { fprintf(stderr, "invalid relay policy\n"); return 2; }
    }
#ifdef VLINK_HOME_REGISTRATION
    if (managed && (!gateway_port || reuse_port || strcmp(bind_addr, "127.0.0.1"))) return 2;
#endif
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
#ifdef _WIN32
    if (reuse_port) { fprintf(stderr, "use the Windows gateway supervisor instead of --reuse-port\n"); return 2; }
#ifdef VLINK_HOME_REGISTRATION
    if (managed && GetFileType(GetStdHandle(STD_INPUT_HANDLE)) != FILE_TYPE_PIPE) return 2;
#endif
#else
    signal(SIGUSR1, start_drain);
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = request_reload;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGHUP, &sa, NULL);
    }
    signal(SIGPIPE, SIG_IGN);
#endif
#ifdef VLINK_HOME_REGISTRATION
    const char *policy_path = (gateway_port == 0 && argc >= 4) ? argv[3] : NULL;
#else
    const char *policy_path = (argc >= 4) ? argv[3] : NULL;
#endif
    vlink_node *node;
    vlink_options o = VLINK_OPTIONS_INIT;
    o.config.identity_home = argv[1];
    o.config.bind_addr = bind_addr;
    o.config.tcp_port = (uint16_t)port;
    /* vlink-relay accepts TCP only (accept_peer enforces tcp_active); disable UDP socket creation
     * completely so public --bind deployments expose zero unauthenticated UDP amplification surface. */
    o.disable_udp = 1;
    o.reuse_port = reuse_port;
    if (vlink_open(&o, &node)) { fprintf(stderr, "relay open failed\n"); return 1; }
#ifdef VLINK_HOME_REGISTRATION
    if (gateway_port) {
        vlink_peer peer;
        if (vlink_node_peer(node, rules[0].publisher, &peer)) {
            fprintf(stderr, "gateway not paired\n"); vlink_node_close(node); return 1;
        }
        gateway_node = node;
#ifndef _WIN32
        if (reuse_port) {
            staging = getenv("VLINK_SWAP_STAGE") != NULL;
            signal(SIGUSR2, staging ? request_promote : request_prepare);
        }
#endif
    }
#endif
    vlink_node_set_accept(node, accept_peer, NULL);
    printf("READY %u\n", (unsigned)vlink_node_tcp_port(node));
#ifdef VLINK_HOME_REGISTRATION
    if (gateway_port && reuse_port) printf("SWAP_GATEWAY 1 %u\n", (unsigned)gateway_port);
    if (managed) printf("MANAGED 1 %u\n", (unsigned)gateway_port);
#endif
    fflush(stdout);
    int status = 0;
    int drain_started = 0;
    uint64_t drain_started_at = 0;
    while (!stopping) {
        if (vlink_poll(node, 10) < 0 && errno != EINTR) { status = 1; break; }
        now = vl_monotonic_ms();
#ifdef VLINK_HOME_REGISTRATION
        if (managed && !draining) supervisor_step();
        /* PREPARE leaves both old listeners live. A staged relay first exposes
         * only a private ephemeral probe port, then promotes on explicit ACK. */
        if ((prepare || promote || staging == 2) && !draining) {
            client *pub = lookup("home/router/tls");
            if (staging == 2 && (!pub || !pub->session || vlink_session_get_state(pub->session) != VLINK_OPEN)) {
                /* Never promote a different session using a stale successful probe. */
                status = 1;
                break;
            }
            if (pub && pub->session && vlink_session_get_state(pub->session) == VLINK_OPEN) {
                if (staging == 2 && promote) {
                    vlink_session_stop_listeners(pub->session);
                    if (vlink_forward_listen(node, pub->session, "127.0.0.1", gateway_port, "home-tls", NULL)) {
                        status = 1;
                        break;
                    }
                    staging = 0;
                    promote = 0;
#ifndef _WIN32
                    signal(SIGUSR2, request_prepare);
#endif
                    puts("ONLINE"); fflush(stdout);
                } else if (prepare && vlink_session_send_drain(pub->session, 30) == VLINK_OK) {
                    pub->drain_sent = 1;
                    prepare = 0;
                }
            }
        }
#endif
        if (reload_requested) {
            reload_requested = 0;
            if (policy_path) {
                if (load_policy(policy_path)) {
                    /* Evict only IDLE standby registrations whose route was removed; active bridges stay alive! */
                    unsigned evicted = 0;
                    for (size_t i = 0; i < MAX_CLIENTS; ++i) {
                        client *ci = &clients[i];
                        if (ci->session && ci->registration.token && !ci->other &&
                            !allowed(ci->registration.service.name, ci->id, NULL)) {
                            unregister_peer(ci);
                            evicted++;
                        }
                    }
                    fprintf(stderr, "RELAY POLICY RELOADED (rules=%zu, evicted_idle=%u, active bridges preserved)\n",
                            nrules, evicted);
                } else {
                    fprintf(stderr, "RELAY POLICY RELOAD REJECTED (kept rules=%zu)\n", nrules);
                }
            }
        }
        if (draining && !drain_started) {
            drain_started = 1;
            drain_started_at = now;
            vlink_node_stop_accepting(node);
            for (size_t i = 0; i < MAX_CLIENTS; ++i)
                if (clients[i].session) vlink_session_stop_listeners(clients[i].session);
            fprintf(stderr, "RELAY DRAINING (advisory=30s, no forced close)\n");
        }
        for (size_t i = 0; i < MAX_CLIENTS; ++i) if (clients[i].session) maintain(&clients[i]);
        for (size_t i = 0; i < MAX_CLIENTS; ++i) if (clients[i].session) process(&clients[i]);
        report_relay();
        if (drain_started) {
            unsigned active_work = 0;
            for (size_t i = 0; i < MAX_CLIENTS; ++i) {
                if (!clients[i].session || vlink_session_get_state(clients[i].session) != VLINK_OPEN) continue;
                if (!clients[i].drain_sent && vlink_session_send_drain(clients[i].session, 30) == VLINK_OK) {
                    clients[i].drain_sent = 1;
                }
                if (clients[i].other) active_work++;
                active_work += vlink_session_forward_count(clients[i].session);
            }
            if (active_work) drain_started_at = now; /* allow final writes and FINs to flush */
            if (active_work == 0 && now >= drain_started_at + 2000ULL) {
                fprintf(stderr, "RELAY DRAINED (active_work=%u)\n", active_work);
                break;
            }
        }
    }
    vlink_node_close(node);
    free(clients);
    free(rules);
    return status;
}
