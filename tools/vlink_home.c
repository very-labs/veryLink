/* The ingress carries opaque TLS bytes. Only the home gateway terminates TLS. */
#define _POSIX_C_SOURCE 200809L
#include <vlink/vlink.h>
#include <vlink/race.h>
#include "platform/vlink_os.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#ifdef VLINK_HOME_REGISTRATION
#include "wire.h"
static int registering;
#endif

static const char loopback[] = "127.0.0.1", service[] = "home-tls";
static volatile sig_atomic_t stopped;
static void stop(int signo) { (void)signo; stopped = 1; }

static uint16_t port(const char *s) {
    if (!*s || strlen(s) > 5 || s[strspn(s, "0123456789")]) return 0;
    unsigned long n = strtoul(s, NULL, 10);
    return n <= 65535 ? (uint16_t)n : 0;
}

static int unicast(const char *s) {
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, s, &v4) == 1)
        return ntohl(v4.s_addr) >= 0x01000000u && ntohl(v4.s_addr) < 0xe0000000u;
    return inet_pton(AF_INET6, s, &v6) == 1 && !IN6_IS_ADDR_UNSPECIFIED(&v6) &&
           !IN6_IS_ADDR_MULTICAST(&v6) && !IN6_IS_ADDR_V4MAPPED(&v6) && !IN6_IS_ADDR_LINKLOCAL(&v6);
}

static int existing_file(const char *home, const char *leaf) {
    char path[544];
    snprintf(path, sizeof path, "%s/%s", home, leaf);
#ifdef _WIN32
    struct _stat64 st;
    return !_stat64(path, &st) && (st.st_mode & _S_IFMT) == _S_IFREG && st.st_size > 0;
#else
    struct stat st;
    return !stat(path, &st) && S_ISREG(st.st_mode) && st.st_size > 0;
#endif
}

static int trusted_tcp(vlink_session *s, const char *expected) {
    vlink_peer peer;
    char id[65];
    if (vlink_session_peer(s, &peer) || vlink_peer_device_id(&peer, id) || strcmp(id, expected)) return 0;
    for (int i = 0; i < vlink_session_path_count(s); ++i) {
        vlink_path_snapshot p;
        if (!vlink_session_path_snapshot(s, i, &p) && p.id == VLINK_PATH_TCP_ID && p.active && p.validated)
            return 1;
    }
    return 0;
}

typedef struct {
    const char *nas;
    vlink_session *session;
} ingress_state;

static void accept_nas(void *ctx, vlink_session *s) {
    ingress_state *state = ctx;
    if (state->session || !trusted_tcp(s, state->nas) || vlink_session_retain(s)) {
        vlink_session_close(s);
        return;
    }
    state->session = s;
}

static int ingress(vlink_node *node, const char *nas, uint16_t entry) {
    ingress_state state = {.nas = nas};
    vlink_node_set_accept(node, accept_nas, &state);
    puts("READY"); fflush(stdout);
    int online = 0, status = 0;
    while (!stopped) {
        if (vlink_poll(node, 50) < 0) { status = 1; break; }
        if (!state.session) continue;
        if (vlink_session_get_state(state.session) == VLINK_CLOSED) {
            /* The SDK retires the forward listener with its session. */
            vlink_session_release(state.session);
            state.session = NULL;
            online = 0;
        } else if (!online) {
            const char *err = vlink_forward_listen(node, state.session, loopback, entry, service, NULL);
            if (err) { fprintf(stderr, "home entry: %s\n", err); status = 1; break; }
            online = 1;
            puts("ONLINE"); fflush(stdout);
        }
    }
    vlink_node_set_accept(node, NULL, NULL);
    if (state.session) vlink_session_release(state.session);
    return status;
}

static uint64_t now_ms(void) {
    return vl_monotonic_ms();
}

#ifdef VLINK_HOME_REGISTRATION
typedef struct {
    vl_msg request;
    uint64_t due, deadline;
    int waiting;
} registration;

static int renew(vlink_session *s, registration *reg) {
    uint64_t now = now_ms();
    vl_msg *req = &reg->request;
    if (!req->request) {
        if (vlink_session_enable_messages(s)) return -1;
        *req = (vl_msg){.type = VL_REGISTER, .request = 1, .name = "home/router/tls"};
        reg->deadline = now + 5000;
    }
    if (now >= reg->deadline) return -1;
    if (!reg->waiting && now >= reg->due) {
        int rc = vl_send(s, req);
        if (rc) return rc < 0 ? -1 : 0;
        reg->waiting = 1;
    }
    if (!reg->waiting) return 0;
    vl_msg answer = {0};
    int rc = vl_recv(s, &answer);
    if (rc) return rc < 0 ? -1 : 0;
    if (answer.type != VL_LEASE || answer.request != req->request || answer.ttl < 3 || answer.ttl > 86400 ||
        !answer.lease || !answer.generation || (req->lease && (req->lease != answer.lease ||
        req->generation != answer.generation))) return -1;
    *req = (vl_msg){.type = VL_RENEW, .request = answer.request + 1,
                    .lease = answer.lease, .generation = answer.generation};
    reg->waiting = 0;
    reg->due = now + answer.ttl * 1000u / 3;
    reg->deadline = now + answer.ttl * 1000u;
    return 1;
}

/* Keep renewing every live lease, including the old one carrying long streams.
 * A second dial is speculative: failure never tears down the first carrier.
 * During SO_REUSEPORT overlap a dial may land on the old relay (BUSY). */
typedef struct {
    vlink_session *session;
    registration lease;
    uint32_t generation;
    int online;
} publisher;

static int register_loop(vlink_node *node, const char *vps, const vlink_dial_options *d) {
    publisher slots[2] = {0};
    uint64_t retry = 0, prepare_until = 0;
    unsigned backoff = 250;
    int failed = 0;
    while (!stopped) {
        uint64_t now = now_ms();
        int online = 0, pending = 0;
        publisher *free_slot = NULL;
        for (unsigned i = 0; i < 2; i++) {
            publisher *p = &slots[i];
            vlink_session *s = p->session;
            if (!s) { free_slot = p; continue; }
            int state = vlink_session_get_state(s);
            if (state == VLINK_OPEN && (p->online || trusted_tcp(s, vps))) {
                int rc = renew(s, &p->lease);
                if (rc < 0) state = VLINK_CLOSED;
                else if (rc > 0 && !p->online) {
                    p->online = 1;
                    backoff = 250;
                    prepare_until = 0;
                }
            } else if (state == VLINK_OPEN) state = VLINK_CLOSED;
            if (state == VLINK_CLOSED) {
                vlink_session_close(s);
                vlink_session_release(s);
                *p = (publisher){0};
                free_slot = p;
                retry = now + (now < prepare_until ? 100 : backoff);
                if (now >= prepare_until && backoff < 8000) backoff *= 2;
                continue;
            }
            if (!p->online) { pending++; continue; }
            online++;
            uint32_t generation = vlink_session_drain_generation(s);
            if (generation != p->generation) {
                p->generation = generation;
                prepare_until = now + 15000;
                retry = now;
            }
        }
        if (online == 2) prepare_until = 0;
        if (free_slot && !pending && (!online || now < prepare_until) && now >= retry) {
            vlink_session *s = NULL;
            vlink_result rc = vlink_dial_peer(node, vps, d, &s);
            if (!rc) {
                if (vlink_session_retain(s)) { vlink_session_close(s); failed = 1; break; }
                free_slot->session = s;
            } else {
                retry = now + (online ? 100 : backoff);
                if (!online && backoff < 8000) backoff *= 2;
            }
        }
        if (vlink_poll(node, 50) < 0) { failed = 1; break; }
    }
    for (unsigned i = 0; i < 2; i++)
        if (slots[i].session) vlink_session_release(slots[i].session);
    return failed;
}
#endif

static int publish(vlink_node *node, const char *vps, const char *host, uint16_t listen, uint16_t tls) {
    if (vlink_forward_add(node, service, loopback, tls) || vlink_forward_allow(node, service, vps)) return 1;
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = host;
    d.transport = VLINK_TRANSPORT_TCP;
    d.tcp_port = listen;
    d.timeout_ms = 5000;
#ifdef VLINK_HOME_REGISTRATION
    if (registering) return register_loop(node, vps, &d);
#endif
    unsigned backoff = 250;
    while (!stopped) {
        vlink_session *s = NULL;
        vlink_result rc = vlink_dial_peer(node, vps, &d, &s);
        if (!rc) {
            if (vlink_session_retain(s)) return 1;
            int failed = 0, online = 0;
            while (!stopped && vlink_session_get_state(s) != VLINK_CLOSED) {
                if (vlink_poll(node, 50) < 0) { failed = 1; break; }
                if (!online && vlink_session_get_state(s) == VLINK_OPEN) {
                    if (!trusted_tcp(s, vps)) { failed = 1; break; }
                    online = 1;
                    backoff = 250;
                }
            }
            vlink_session_release(s);
            if (failed) return 1;
        } else if (rc != VLINK_E_WOULD_BLOCK && rc != VLINK_E_UNREACHABLE && rc != VLINK_E_IO) {
            fprintf(stderr, "home dial: %s\n", vlink_error_string(rc));
            return 1;
        }
        uint64_t retry = now_ms() + backoff;
        while (!stopped && now_ms() < retry) if (vlink_poll(node, 50) < 0) return 1;
        if (backoff < 8000) backoff *= 2;
    }
    return 0;
}

int main(int argc, char **argv) {
    vl_os_init();
    int server = argc == 6 && !strcmp(argv[1], "ingress");
    int client = argc == 7 && !strcmp(argv[1], "publish") && unicast(argv[4]);
#ifdef VLINK_HOME_REGISTRATION
    registering = argc == 7 && !strcmp(argv[1], "register") && unicast(argv[4]);
    client = client || registering;
#endif
    uint16_t listen = server || client ? port(argv[argc - 2]) : 0;
    uint16_t local = server || client ? port(argv[argc - 1]) : 0;
    if (!listen || !local || (server && listen == local) || !*argv[2] || strlen(argv[2]) >= 512 ||
        strlen(argv[3]) != 64 || strspn(argv[3], "0123456789abcdef") != 64 || strspn(argv[3], "0") == 64) {
        fprintf(stderr, "usage: vlink_home ingress HOME NAS_ID LISTEN_PORT ENTRY_PORT\n"
                        "       vlink_home publish HOME VPS_ID HOST LISTEN_PORT TLS_PORT\n");
        return 2;
    }
    if (!existing_file(argv[2], "identity") || !existing_file(argv[2], "peers")) {
        fprintf(stderr, "existing paired home required\n");
        return 1;
    }
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.identity_home = argv[2];
    opts.config.bind_addr = loopback;
    if (server) opts.config.tcp_port = listen;
    vlink_node *node;
    vlink_result rc = vlink_open(&opts, &node);
    if (rc) { fprintf(stderr, "home open: %s\n", vlink_error_string(rc)); return 1; }
    vlink_peer peer;
    int status = 1;
    if (vlink_node_peer(node, argv[3], &peer)) fprintf(stderr, "peer not paired\n");
    else if (server) status = ingress(node, argv[3], local);
    else status = publish(node, argv[3], argv[4], listen, local);
    vlink_node_close(node);
    return status;
}
