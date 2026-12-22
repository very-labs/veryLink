#include <vlink/vlink.h>
#include <vlink/carrier.h>
#include <vlink/race.h>
#include <vlink/link.h>
#ifdef TEST_APPLE_STREAM
#include <vlink_apple/stream.h>
#endif
#include <fcntl.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Only public APIs, real loopback UDP, one virtual clock. The two responders
 * must independently answer probes from the same source in the same tick. */
typedef struct endpoint {
    vlink_node *node;
    char dir[64];
    vlink_session *accepted;
    unsigned opened, closed, errors, accepts, authenticated;
} endpoint;

static uint64_t clock_ms(void *ctx) { return *(uint64_t *)ctx; }

static void accept_one(void *ctx, vlink_session *s) {
    endpoint *e = ctx;
    e->accepted = s;
    e->accepts++;
    vlink_peer peer;
    if (vlink_session_get_state(s) == VLINK_OPEN && !vlink_session_peer(s, &peer)) e->authenticated++;
    if (vlink_session_enable_messages(s)) e->errors++;
}

static void event(void *ctx, const vlink_event *ev) {
    endpoint *e = ctx;
    if (ev->type == VLINK_EVENT_CONNECTED) e->opened++;
    if (ev->type == VLINK_EVENT_DISCONNECTED) {
        e->closed++;
        /* The next handshake can reclaim the old slot before accept runs. */
        if (e->accepted == ev->session) e->accepted = NULL;
    }
}

static int pump(endpoint *nodes, uint64_t *now, int ticks) {
    for (int j = 0; j < ticks; j++) {
        for (int k = 0; k < 3; k++) {
            if (vlink_poll(nodes[k].node, 0) || nodes[k].errors) return -1;
        }
        (*now)++;
    }
    return 0;
}

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "round %u, line %d: %s\n", round, __LINE__, #expr); goto done; \
} } while (0)

static int expect_marker(endpoint *nodes, uint64_t *now, int k, const char *expected) {
    for (int t = 0; t < 100; t++) {
        char value[4];
        size_t size;
        vlink_result rc = vlink_session_recv_message_ex(nodes[k+1].accepted, NULL, value, sizeof value, &size);
        if (!rc) return size == 3 && !memcmp(value, expected, 3);
        if (rc != VLINK_E_WOULD_BLOCK) return 0;
        usleep(1000);
        if (pump(nodes, now, 2)) return 0;
    }
    return 0;
}

static uint16_t loopback_port(int type, int *keep) {
    struct sockaddr_in6 addr = {0};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    socklen_t len = sizeof addr;
    int fd = socket(AF_INET6, type, 0);
    if (fd < 0) return 0;
    int ok = !bind(fd, (struct sockaddr *)&addr, len) && !getsockname(fd, (struct sockaddr *)&addr, &len);
    if (ok && keep) *keep = fd;
    else close(fd);
    return ok ? ntohs(addr.sin6_port) : 0;
}

typedef struct pipe_end {
    struct pipe_end *peer;
    unsigned char buf[97];
    size_t used;
    unsigned blocked, closes;
} pipe_end;

static ptrdiff_t pipe_read(void *ctx, void *dst, size_t cap) {
    pipe_end *e = ctx;
    if (!e->used) return e->peer->closes ? 0 : VLINK_E_WOULD_BLOCK;
    size_t n = cap < e->used ? cap : e->used;
    if (n > 11) n = 11;
    memcpy(dst, e->buf, n);
    e->used -= n;
    memmove(e->buf, e->buf + n, e->used);
    return (ptrdiff_t)n;
}

static ptrdiff_t pipe_write(void *ctx, const void *src, size_t len) {
    pipe_end *e = ctx, *p = e->peer;
    if (p->closes) return VLINK_E_CLOSED;
    size_t n = sizeof p->buf - p->used;
    if (!n) {
        e->blocked++;
        return VLINK_E_WOULD_BLOCK;
    }
    if (n > len) n = len;
    if (n > 17) n = 17;
    memcpy(p->buf + p->used, src, n);
    p->used += n;
    return (ptrdiff_t)n;
}

static void pipe_close(void *ctx) { ((pipe_end *)ctx)->closes++; }

static ptrdiff_t invalid_read(void *ctx, void *dst, size_t cap) {
    (void)ctx;
    (void)dst;
    return (ptrdiff_t)cap + 1;
}

int main(int argc, char **argv) {
    unsigned round = 0, rounds = argc >= 2 ? (unsigned)strtoul(argv[1], NULL, 10) : 500;
    const char *mode = argc > 2 ? argv[2] : "ipv4";
    int mixed = !strcmp(mode, "dual"), tcp = !strcmp(mode, "tcp6"), fallback = !strcmp(mode, "fallback6");
    int platform = !strcmp(mode, "platform");
    int race = !strcmp(mode, "race"), multi = platform || !strcmp(mode, "multi");
    int callbacks = !strcmp(mode, "callbacks");
    int apple = 0;
#ifdef TEST_APPLE_STREAM
    apple = !strcmp(mode, "apple-stream");
    CFReadStreamRef inputs[4] = {0};
    CFWriteStreamRef outputs[4] = {0};
#endif
    int external = callbacks || apple || !strcmp(mode, "external");
    pipe_end pipes[4] = {0};
    int recover = !strcmp(mode, "recover");
    if (recover || !strcmp(mode, "overlap")) tcp = 1;
    int stream = tcp || fallback || external || race || multi || recover;
    uint16_t ports[3] = {0};
    const char *hosts[3] = {"::1", "::1", "::1"};
    if (mixed) { hosts[0] = "::"; hosts[1] = "127.0.0.1"; }
    else if (!strcmp(mode, "ipv4")) hosts[0] = hosts[1] = hosts[2] = "127.0.0.1";
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    else if (!strcmp(mode, "coord4") || !strcmp(mode, "relay4") || !strcmp(mode, "cold4") || !strcmp(mode, "upgrade4"))
        hosts[0] = hosts[1] = hosts[2] = "127.0.0.1";
    else if (!strcmp(mode, "coord6") || !strcmp(mode, "relay6") || !strcmp(mode, "cold6") || !strcmp(mode, "upgrade6")) hosts[0] = "::1";
#endif
    else if (!stream && strcmp(mode, "ipv6")) return 1;
    endpoint nodes[3] = {0};
    uint64_t now = 1000;
    vlink_session *pinned = NULL;
    int rc = 1;
    int sink = -1;
    uint16_t silent = fallback || race ? loopback_port(SOCK_DGRAM, &sink) : 0;
    REQUIRE(!(fallback || race) || silent);
    REQUIRE(rounds && rounds <= 100000);
    for (int k = 0; k < 3; k++) {
        endpoint *e = &nodes[k];
        strcpy(e->dir, "/tmp/vlink-soak-XXXXXX");
        REQUIRE(mkdtemp(e->dir));
        vlink_options opts = VLINK_OPTIONS_INIT;
        opts.config.bind_addr = external ? NULL : hosts[k];
        if (stream && !external && !platform && k) {
            ports[k] = loopback_port(SOCK_STREAM, NULL);
            REQUIRE(ports[k]);
            opts.config.tcp_port = ports[k];
        }
        opts.config.now_ms = clock_ms;
        opts.config.now_ctx = &now;
        opts.config.identity_home = e->dir;
        REQUIRE((external ? vlink_carrier_open : vlink_open)(&opts, &e->node) == VLINK_OK);
        if (external) {
            REQUIRE(!vlink_node_udp_port(e->node) && !vlink_node_tcp_port(e->node));
            REQUIRE(!vlink_node_watches(e->node, NULL, 0));
            REQUIRE(!vlink_poll(e->node, -1));
        }
        if (k) vlink_node_set_accept(e->node, accept_one, e);
        vlink_node_set_event_handler(e->node, event, e);
    }
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    int relay = !strcmp(mode, "relay4") || !strcmp(mode, "relay6");
    int upgrade = !strcmp(mode, "upgrade4") || !strcmp(mode, "upgrade6");
    int cold = upgrade || !strcmp(mode, "cold4") || !strcmp(mode, "cold6");
    if (relay || cold || !strcmp(mode, "coord6") || !strcmp(mode, "coord4")) {
        /* Clients 0 and 1 have independent encrypted sessions to server 2. */
        vlink_session *client[2], *server[2];
        vlink_session *inner[2] = {0};
        const char *ids[3];
        for (int i = 0; i < 3; i++) ids[i] = vlink_node_public_key(nodes[i].node);
        for (int i = 0; i < 3; i++) {
            int dst = i == 2 ? 1 : 2, src = i == 2 ? 0 : i;
            char *text = vlink_pairing_text(nodes[dst].node, 60);
            vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
            d.pairing_text = text;
            d.host = hosts[dst];
            vlink_session *s = NULL;
            nodes[dst].accepted = NULL;
            REQUIRE(text && !vlink_dial(nodes[src].node, &d, &s));
            vlink_free(text);
            for (int t = 0; t < 100 && (!nodes[dst].accepted || !vlink_session_paired(nodes[dst].accepted) ||
                                        !vlink_session_paired(s)); t++) {
                REQUIRE(!pump(nodes, &now, 3));
                usleep(1000);
            }
            REQUIRE(nodes[dst].accepted && vlink_session_paired(nodes[dst].accepted) && vlink_session_paired(s));
            if (i < 2) {
                client[i] = s;
                server[i] = nodes[dst].accepted;
                REQUIRE(!vlink_session_enable_messages(s));
            } else if (relay) {
                inner[0] = s;
                inner[1] = nodes[dst].accepted;
                REQUIRE(!vlink_session_enable_messages(s));
            } else {
                vlink_session_close(s);
                vlink_session_close(nodes[dst].accepted);
                REQUIRE(!pump(nodes, &now, 5));
            }
        }
        uint8_t tx[12] = {1}, bad[65] = {0};
        if (cold) {
            REQUIRE(!nodes[1].accepted && nodes[1].accepts == 1);
            REQUIRE(vlink_relay_accept(client[1], ids[2], ids[0], tx, 0) == VLINK_E_INVALID_ARGUMENT);
            REQUIRE(vlink_relay_accept(client[1], ids[0], ids[2], tx, 50) == VLINK_E_REJECTED);
            REQUIRE(!vlink_relay_accept(client[1], ids[2], ids[0], tx, 50));
            REQUIRE(vlink_relay_accept(client[1], ids[2], ids[0], tx, 50) == VLINK_E_WOULD_BLOCK);
            vlink_relay_stop(client[1]);
            REQUIRE(!vlink_relay_bridge(server[0], ids[0], server[1], ids[1], tx));
            bad[0] = 7;
            REQUIRE(!vlink_relay_accept(client[1], ids[2], ids[0], bad, 50));
            REQUIRE(!vlink_relay_dial(client[0], ids[2], ids[1], tx, 50, &inner[0]));
            REQUIRE(!pump(nodes, &now, 55));
            REQUIRE(vlink_session_get_state(inner[0]) == VLINK_CLOSED && nodes[1].accepts == 1);
            REQUIRE(nodes[0].opened == 2 && nodes[1].opened == 2);
            vlink_relay_stop(server[0]);
            for (round = 0; round < rounds; round++) {
                tx[0] = 2;
                memcpy(tx + 1, &round, sizeof round);
                REQUIRE(!vlink_relay_bridge(server[0], ids[0], server[1], ids[1], tx));
                REQUIRE(!vlink_relay_accept(client[1], ids[2], ids[0], tx, 1500));
                REQUIRE(!vlink_relay_dial(client[0], ids[2], ids[1], tx, 1500, &inner[0]));
                REQUIRE(vlink_session_get_state(inner[0]) == VLINK_CONNECTING);
                REQUIRE(vlink_session_send_message_ex(inner[0], VLINK_MSG_TEXT, tx, sizeof tx) == VLINK_E_WOULD_BLOCK);
                REQUIRE(!vlink_session_enable_messages(inner[0]));
                for (int t = 0; t < 300 && (!nodes[1].accepted || vlink_session_get_state(inner[0]) != VLINK_OPEN); t++) {
                    REQUIRE(!pump(nodes, &now, 4));
                    if (t > 4) usleep(1000);
                }
                inner[1] = nodes[1].accepted;
                REQUIRE(inner[1] && nodes[1].authenticated == round + 1 && nodes[1].accepts == round + 2);
                for (int k = 0; k < 2; k++) {
                    vlink_path_snapshot path;
                    REQUIRE(nodes[k].opened == round + 3 && vlink_session_get_state(inner[k]) == VLINK_OPEN);
                    REQUIRE(!vlink_session_path_snapshot(inner[k], 0, &path) && !path.validated &&
                            !path.active && !path.sent_packets && !path.received_packets);
                    REQUIRE(!vlink_session_path_snapshot(inner[k], 1, &path) && path.id == VLINK_PATH_RELAY_ID &&
                            path.active && path.validated && path.sent_packets && path.received_packets);
                    REQUIRE(vlink_session_path_use(inner[k], 0) < 0);
                    REQUIRE(vlink_session_path_add(inner[k], hosts[1-k], 1234, 2) < 0);
                    REQUIRE(!vlink_session_send_message_ex(inner[k], VLINK_MSG_TEXT, tx, sizeof tx));
                    size_t n = 0;
                    for (int t = 0; t < 200 && !n; t++) {
                        REQUIRE(!pump(nodes, &now, 4));
                        vlink_result r = vlink_session_recv_message_ex(inner[1-k], NULL, bad, sizeof bad, &n);
                        REQUIRE(!r || r == VLINK_E_WOULD_BLOCK);
                        if (t > 3 && !n) usleep(1000);
                    }
                    REQUIRE(n == sizeof tx && !memcmp(tx, bad, n));
                }
                if (upgrade) {
                    vlink_endpoint ep[2];
                    vlink_path_snapshot path;
                    for (int k = 0; k < 2; k++) {
                        ep[k] = (vlink_endpoint){.family = hosts[1-k][0] == ':' ? VLINK_IPV6 : VLINK_IPV4,
                                                 .port = vlink_node_udp_port(nodes[1-k].node)};
                        REQUIRE(inet_pton(ep[k].family == VLINK_IPV6 ? AF_INET6 : AF_INET, hosts[1-k], ep[k].address) == 1);
                        REQUIRE(vlink_relay_try_udp(inner[k], &ep[k], 0) == VLINK_E_INVALID_ARGUMENT);
                        REQUIRE(vlink_relay_try_udp(client[k], &ep[k], 1000) == VLINK_E_UNSUPPORTED);
                    }
                    REQUIRE(!vlink_relay_try_udp(inner[0], &ep[0], 50));
                    REQUIRE(vlink_session_path_probe(inner[0], 0) < 0);
                    REQUIRE(vlink_relay_try_udp(inner[0], &ep[0], 50) == VLINK_E_WOULD_BLOCK);
                    REQUIRE(!pump(nodes, &now, 3));
                    now += 51;
                    REQUIRE(!pump(nodes, &now, 3));
                    for (int k = 0; k < 2; k++) {
                        REQUIRE(!vlink_session_path_snapshot(inner[k], 0, &path) && !path.validated && !path.active);
                        REQUIRE(!vlink_session_path_snapshot(inner[k], 1, &path) && path.validated && path.active);
                        REQUIRE(!vlink_session_path_probe(inner[k], VLINK_PATH_RELAY_ID));
                        REQUIRE(!vlink_relay_try_udp(inner[k], &ep[k], 1500));
                    }
                    for (int t = 0; t < 300; t++) {
                        REQUIRE(!pump(nodes, &now, 3));
                        int ready = 0;
                        for (int k = 0; k < 2; k++) {
                            REQUIRE(!vlink_session_path_snapshot(inner[k], 0, &path));
                            ready += !!path.validated;
                        }
                        if (ready == 2) break;
                        if (t > 4) usleep(1000);
                    }
                    for (int k = 0; k < 2; k++) {
                        REQUIRE(!vlink_session_path_snapshot(inner[k], 1, &path) && path.active && path.validated);
                        REQUIRE(!vlink_session_path_use(inner[k], 0));
                        REQUIRE(!vlink_session_path_snapshot(inner[k], 0, &path) && path.validated && path.active &&
                                path.received_packets && path.sent_packets);
                        REQUIRE(!vlink_session_path_use(inner[k], VLINK_PATH_RELAY_ID));
                        vlink_relay_stop(inner[k]);
                        REQUIRE(!vlink_session_path_snapshot(inner[k], 0, &path) && path.active);
                        REQUIRE(!vlink_session_path_snapshot(inner[k], 1, &path) && !path.validated);
                    }
                    vlink_relay_stop(server[1]);
                    for (int k = 0; k < 2; k++) {
                        tx[11] = (uint8_t)(k + 1);
                        REQUIRE(!vlink_session_send_message_ex(inner[k], VLINK_MSG_TEXT, tx, sizeof tx));
                        size_t n = 0;
                        for (int t = 0; t < 200 && !n; t++) {
                            REQUIRE(!pump(nodes, &now, 4));
                            vlink_result r = vlink_session_recv_message_ex(inner[1-k], NULL, bad, sizeof bad, &n);
                            REQUIRE(!r || r == VLINK_E_WOULD_BLOCK);
                            if (t > 3 && !n) usleep(1000);
                        }
                        REQUIRE(n == sizeof tx && !memcmp(tx, bad, n));
                        REQUIRE(nodes[k].opened == round + 3 && nodes[1].accepts == round + 2);
                    }
                    tx[11] = 0;
                    vlink_session_close(inner[0]);
                    vlink_session_close(inner[1]);
                } else vlink_relay_stop(server[1]);
                if (!upgrade && !round) now += 3501;
                else {
                    vlink_relay_stop(inner[0]);
                    vlink_relay_stop(client[1]);
                }
                REQUIRE(!pump(nodes, &now, 5));
                REQUIRE(!nodes[1].accepted && vlink_session_get_state(inner[0]) == VLINK_CLOSED);
                REQUIRE(nodes[2].opened == 2 && !nodes[2].closed);
            }
            REQUIRE(!vlink_relay_accept(client[1], ids[2], ids[0], tx, 1500));
            REQUIRE(!vlink_node_forget_peer(nodes[1].node, ids[0]));
            REQUIRE(vlink_relay_accept(client[1], ids[2], ids[0], tx, 1500) == VLINK_E_NOT_PAIRED);
            printf("ok: %u %s %s\n", rounds, mode, upgrade ? "relay to UDP, same session" :
                   "relay-only authenticated reconnects, no direct business packets");
            rc = 0;
            goto done;
        }
        if (relay) {
            REQUIRE(vlink_relay_bridge(server[0], ids[1], server[1], ids[0], tx) == VLINK_E_REJECTED);
            REQUIRE(vlink_relay_attach(inner[0], ids[1], client[1], ids[2], tx) == VLINK_E_INVALID_ARGUMENT);
            REQUIRE(vlink_relay_attach(inner[0], ids[1], client[0], ids[2], bad) == VLINK_E_INVALID_ARGUMENT);
            REQUIRE(vlink_session_path_add(inner[0], hosts[1], 1, VLINK_PATH_RELAY_ID) < 0);
            /* A different invitation cannot validate even one direction. */
            bad[0] = 7;
            REQUIRE(!vlink_relay_bridge(server[0], ids[0], server[1], ids[1], bad));
            for (int k = 0; k < 2; k++) REQUIRE(!vlink_relay_attach(inner[k], ids[1-k], client[k], ids[2], tx));
            REQUIRE(!pump(nodes, &now, 20));
            now += 3501;
            REQUIRE(!pump(nodes, &now, 5));
            for (int k = 0; k < 2; k++) REQUIRE(!vlink_session_path_validated(inner[k], 1));
            vlink_relay_stop(server[1]);
            for (round = 0; round < rounds; round++) {
                memcpy(tx + 1, &round, sizeof round);
                REQUIRE(!vlink_relay_bridge(server[0], ids[0], server[1], ids[1], tx));
                for (int k = 0; k < 2; k++) {
                    REQUIRE(!vlink_relay_attach(inner[k], ids[1-k], client[k], ids[2], tx));
                    REQUIRE(vlink_relay_attach(inner[k], ids[1-k], client[k], ids[2], tx) == VLINK_E_WOULD_BLOCK);
                    REQUIRE(vlink_session_path_use(inner[k], VLINK_PATH_RELAY_ID) < 0);
                }
                for (int t = 0; t < 200 && (!vlink_session_path_validated(inner[0], 1) ||
                                             !vlink_session_path_validated(inner[1], 1)); t++) {
                    REQUIRE(!pump(nodes, &now, 5));
                    if (t > 2) usleep(1000);
                }
                vlink_path_snapshot before[2], after;
                for (int k = 0; k < 2; k++) {
                    REQUIRE(!vlink_session_path_snapshot(inner[k], 1, &before[k]));
                    REQUIRE(before[k].id == VLINK_PATH_RELAY_ID && before[k].validated && !before[k].active);
                }
                if (!round) {
                    /* One control message, two authenticated arrivals, one delivery. */
                    vlink_path_snapshot udp;
                    REQUIRE(!vlink_session_path_snapshot(inner[1], 0, &udp));
                    REQUIRE(!vlink_session_set_redundant(inner[0], 1, VLINK_PATH_RELAY_ID));
                    REQUIRE(!vlink_session_send_message_ex(inner[0], VLINK_MSG_TEXT, "both", 4));
                    REQUIRE(!pump(nodes, &now, 35));
                    REQUIRE(!vlink_session_path_snapshot(inner[1], 0, &after) && after.received_packets > udp.received_packets);
                    REQUIRE(!vlink_session_path_snapshot(inner[1], 1, &after) && after.received_packets > before[1].received_packets);
                    size_t n = 0;
                    REQUIRE(!vlink_session_recv_message_ex(inner[1], NULL, bad, sizeof bad, &n) && n == 4 && !memcmp(bad, "both", 4));
                    REQUIRE(vlink_session_recv_message_ex(inner[1], NULL, bad, sizeof bad, &n) == VLINK_E_WOULD_BLOCK);
                    REQUIRE(!vlink_session_set_redundant(inner[0], 0, 0));
                }
                for (int k = 0; k < 2; k++) REQUIRE(!vlink_session_path_use(inner[k], VLINK_PATH_RELAY_ID));
                if (!round) {
                    for (int j = 0; j < 5; j++) {
                        now += 1000;
                        REQUIRE(!pump(nodes, &now, 20));
                        REQUIRE(vlink_session_path_validated(inner[0], 1) && vlink_session_path_validated(inner[1], 1));
                    }
                }
                for (int phase = 0; phase < 2; phase++) {
                    if (phase) {
                        vlink_relay_stop(server[0]);
                        if (!round) now += 3501; /* silent intermediary */
                        else {
                            vlink_relay_stop(inner[0]);
                            vlink_relay_stop(client[1]);
                        }
                        REQUIRE(!pump(nodes, &now, 3));
                    }
                    for (int k = 0; k < 2; k++) {
                        tx[9] = (uint8_t)phase;
                        tx[10] = (uint8_t)k;
                        REQUIRE(!vlink_session_send_message_ex(inner[k], VLINK_MSG_TEXT, tx, sizeof tx));
                        size_t n = 0;
                        for (int t = 0; t < 200 && !n; t++) {
                            REQUIRE(!pump(nodes, &now, 4));
                            vlink_result r = vlink_session_recv_message_ex(inner[1-k], NULL, bad, sizeof bad, &n);
                            REQUIRE(!r || r == VLINK_E_WOULD_BLOCK);
                            if (t > 2 && !n) usleep(1000);
                        }
                        REQUIRE(n == sizeof tx && !memcmp(tx, bad, n));
                        REQUIRE(!vlink_session_path_snapshot(inner[1-k], 1, &after));
                        if (!phase) REQUIRE(after.active && after.received_packets > before[1-k].received_packets);
                        else REQUIRE(!after.validated && !after.active);
                        REQUIRE(vlink_session_recv_message_ex(server[k], NULL, bad, sizeof bad, &n) == VLINK_E_WOULD_BLOCK);
                    }
                }
                REQUIRE(nodes[0].opened == 2 && nodes[1].opened == 2 && nodes[2].opened == 2);
                REQUIRE(!nodes[0].closed && !nodes[1].closed && !nodes[2].closed);
            }
            tx[11] = 1;
            REQUIRE(!vlink_relay_attach(inner[0], ids[1], client[0], ids[2], tx));
            REQUIRE(!vlink_node_forget_peer(nodes[0].node, ids[2]));
            REQUIRE(vlink_relay_attach(inner[0], ids[1], client[0], ids[2], tx) == VLINK_E_NOT_PAIRED);
            REQUIRE(vlink_session_get_state(inner[0]) == VLINK_OPEN);
            REQUIRE(!vlink_relay_bridge(server[0], ids[0], server[1], ids[1], tx)); /* teardown bound */
            printf("ok: %u %s attach, relay and return to direct without reconnect\n", rounds, mode);
            rc = 0;
            goto done;
        }
        vlink_endpoint ep = {.port = 17}, direct = {0};
        REQUIRE(vlink_coord_offer(server[0], ids[1], server[1], ids[0], tx, 500) == VLINK_E_REJECTED);
        REQUIRE(vlink_coord_offer(server[0], ids[0], client[1], ids[1], tx, 500) == VLINK_E_INVALID_ARGUMENT);
        REQUIRE(vlink_coord_take(client[0], ids[2], ids[1], tx, &ep) == VLINK_E_WOULD_BLOCK);
        REQUIRE(!vlink_session_send_message_ex(server[0], VLINK_MSG_TEXT, "app", 3));
        REQUIRE(!vlink_session_send_message_ex(server[0], VLINK_MSG_COORD_OFFER, bad, sizeof bad));
        for (round = 0; round < rounds; round++) {
            memcpy(tx + 1, &round, sizeof round);
            int a = round % 2, b = 1 - a;
            REQUIRE(!vlink_session_send_message_ex(client[b], VLINK_MSG_REQUEST, tx, sizeof tx));
            size_t n = 0;
            for (int t = 0; t < 100 && !n; t++) {
                REQUIRE(!pump(nodes, &now, 3));
                vlink_result r = vlink_session_recv_message_ex(server[b], NULL, bad, sizeof bad, &n);
                REQUIRE(!r || r == VLINK_E_WOULD_BLOCK);
                if (!n) usleep(1000);
            }
            REQUIRE(n == sizeof tx && !memcmp(tx, bad, n));
            REQUIRE(!vlink_coord_offer(server[a], ids[a], server[b], ids[b], tx, 500));
            if (!round) {
                REQUIRE(!vlink_coord_offer(server[a], ids[a], server[b], ids[b], tx, 500));
                REQUIRE(vlink_coord_take(client[a], ids[b], ids[2], tx, &ep) == VLINK_E_REJECTED);
                for (int j = 0; j < 2; j++) {
                    vlink_result rejected = VLINK_E_WOULD_BLOCK;
                    for (int t = 0; t < 100 && rejected == VLINK_E_WOULD_BLOCK; t++) {
                        REQUIRE(!pump(nodes, &now, 2));
                        rejected = vlink_coord_take(client[a], ids[2], ids[b], j ? (uint8_t[12]){3} : tx, &ep);
                        if (rejected == VLINK_E_WOULD_BLOCK) usleep(1000);
                    }
                    REQUIRE(rejected == VLINK_E_REJECTED);
                }
                REQUIRE(ep.port == 17);
            }
            vlink_result r = VLINK_E_WOULD_BLOCK;
            for (int t = 0; t < 100 && r == VLINK_E_WOULD_BLOCK; t++) {
                REQUIRE(!pump(nodes, &now, 3));
                r = vlink_coord_take(client[a], ids[2], ids[b], tx, &ep);
                if (r == VLINK_E_WOULD_BLOCK) usleep(1000);
            }
            REQUIRE(!r && ep.port == vlink_node_udp_port(nodes[b].node));
            REQUIRE(ep.family == (hosts[0][0] == ':' ? VLINK_IPV6 : VLINK_IPV4));
            if (!a) direct = ep;
            REQUIRE(vlink_coord_take(client[a], ids[2], ids[b], tx, &ep) == VLINK_E_WOULD_BLOCK);
        }
        size_t n = 0;
        REQUIRE(!vlink_session_recv_message_ex(client[0], NULL, bad, sizeof bad, &n) && n == 3 && !memcmp(bad, "app", 3));
        now += 501;
        REQUIRE(vlink_coord_offer(server[0], ids[0], server[1], ids[1], tx, 500) == VLINK_E_WOULD_BLOCK);
        REQUIRE(!vlink_node_forget_peer(nodes[2].node, ids[1]));
        REQUIRE(vlink_coord_offer(server[0], ids[0], server[1], ids[1], tx, 2000) == VLINK_E_NOT_PAIRED);
        /* The coordinator is no longer needed: reconnect directly, with
         * independent end-to-end identity verification on the candidate. */
        vlink_policy_input policy = {.npaths = 1, .pin = -1, .prefer = {-1}, .current_primary = -1};
        policy.paths[0].used = 1;
        policy.paths[0].kind = VLINK_PATH_LAN;
        vlink_dial_race *dial = NULL;
        vlink_session *connected = NULL;
        REQUIRE(!vlink_dial_race_open(nodes[0].node, ids[1], &policy, &direct, 2000, &dial));
        for (int t = 0; t < 100 && (!connected || !nodes[1].accepted); t++, now++) {
            REQUIRE(!vlink_poll(nodes[0].node, 1) && !vlink_poll(nodes[1].node, 1));
            if (!connected) {
                vlink_result r = vlink_dial_race_take(dial, &connected, NULL);
                REQUIRE(!r || r == VLINK_E_WOULD_BLOCK);
            }
        }
        REQUIRE(connected && nodes[1].accepted && vlink_session_get_state(connected) == VLINK_OPEN);
        vlink_dial_race_close(dial);
        REQUIRE(!vlink_node_forget_peer(nodes[0].node, ids[1]));
        REQUIRE(vlink_coord_take(client[0], ids[2], ids[1], tx, &ep) == VLINK_E_NOT_PAIRED);
        printf("ok: %u authenticated %s introductions\n", rounds, mode);
        rc = 0;
        goto done;
    }
#endif
    if (mixed) {
        char *text = vlink_pairing_text(nodes[0].node, 60);
        REQUIRE(text && !strncmp(text, "PT4-", 4));
        vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
        d.pairing_text = text;
        vlink_session *bad = NULL;
        REQUIRE(vlink_dial(nodes[2].node, &d, &bad) == VLINK_E_INVALID_ARGUMENT && !bad);
        REQUIRE(vlink_pair_with_text(nodes[2].node, text, NULL, NULL, &bad) && !bad);
        vlink_free(text);
    }
    if (callbacks) {
        pipe_end *a = &pipes[0];
        a->peer = &pipes[1];
        vlink_carrier_io bad = {a, invalid_read, pipe_write, pipe_close};
        REQUIRE(!vlink_carrier_accept_io(nodes[1].node, &bad));
        REQUIRE(!pump(nodes, &now, 2) && a->closes == 1);
        bad.read = pipe_read;
        REQUIRE(!vlink_carrier_accept_io(nodes[1].node, &bad));
        now += 6000;
        REQUIRE(!pump(nodes, &now, 2) && a->closes == 2);
        a->peer->closes = 1;
        REQUIRE(!vlink_carrier_accept_io(nodes[1].node, &bad));
        REQUIRE(!pump(nodes, &now, 2) && a->closes == 3);
    }
    for (; round < rounds; round++) {
        vlink_session *sessions[2];
        vlink_dial_race *pending[2] = {0};
        memset(pipes, 0, sizeof pipes);
        for (int k = 0; k < 2; k++) {
            endpoint *server = &nodes[k + 1];
            server->accepted = NULL;
#ifdef TEST_APPLE_STREAM
            if (apple) {
                int a = k * 2, b = a + 1;
                CFStreamCreateBoundPair(NULL, &inputs[a], &outputs[b], 97);
                CFStreamCreateBoundPair(NULL, &inputs[b], &outputs[a], 97);
                REQUIRE(inputs[a] && inputs[b] && outputs[a] && outputs[b]);
                REQUIRE(vlink_apple_stream_accept(server->node, inputs[b], outputs[b]) == VLINK_E_INVALID_ARGUMENT);
                for (int j = a; j <= b; j++) REQUIRE(CFReadStreamOpen(inputs[j]) && CFWriteStreamOpen(outputs[j]));
                REQUIRE(!vlink_apple_stream_accept(server->node, inputs[b], outputs[b]));
                char *text = round ? NULL : vlink_pairing_text(server->node, 60);
                const char *id = round ? vlink_node_public_key(server->node) : NULL;
                REQUIRE(vlink_apple_stream_dial(nodes[0].node, inputs[a], outputs[a], "PT3-", NULL,
                                                 &sessions[k]) == VLINK_E_INVALID_ARGUMENT && !sessions[k]);
                REQUIRE(CFReadStreamGetStatus(inputs[a]) == kCFStreamStatusOpen &&
                        CFWriteStreamGetStatus(outputs[a]) == kCFStreamStatusOpen);
                REQUIRE(!vlink_apple_stream_dial(nodes[0].node, inputs[a], outputs[a], text, id, &sessions[k]));
                if (text) vlink_free(text);
                continue;
            }
#endif
            if (callbacks) {
                pipe_end *a = &pipes[2*k], *b = a + 1;
                a->peer = b;
                b->peer = a;
                vlink_carrier_io tx = {a, pipe_read, pipe_write, pipe_close};
                vlink_carrier_io rx = {b, pipe_read, pipe_write, pipe_close};
                REQUIRE(!vlink_carrier_accept_io(server->node, &rx));
                char *text = round ? NULL : vlink_pairing_text(server->node, 60);
                const char *id = round ? vlink_node_public_key(server->node) : NULL;
                REQUIRE(vlink_carrier_dial_io(nodes[0].node, &tx, "PT3-", NULL, &sessions[k]) == VLINK_E_INVALID_ARGUMENT);
                REQUIRE(!a->closes && !sessions[k]);
                REQUIRE(!vlink_carrier_dial_io(nodes[0].node, &tx, text, id, &sessions[k]));
                if (text) vlink_free(text);
                continue;
            }
            if (external) {
                int pair[2];
                REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                REQUIRE(vlink_carrier_accept_fd(server->node, pair[1]) == VLINK_E_INVALID_ARGUMENT);
                for (int j = 0; j < 2; j++) REQUIRE(!fcntl(pair[j], F_SETFL, O_NONBLOCK));
                REQUIRE(!vlink_carrier_accept_fd(server->node, pair[1]));
                char *text = round ? NULL : vlink_pairing_text(server->node, 60);
                const char *id = round ? vlink_node_public_key(server->node) : NULL;
                REQUIRE(round || (text && !strncmp(text, "PT3-", 4)));
                if (!round) {
                    vlink_session *bad = NULL;
                    REQUIRE(vlink_carrier_dial_fd(nodes[0].node, pair[0], NULL,
                        vlink_node_public_key(server->node), &bad) == VLINK_E_NOT_PAIRED && !bad);
                    REQUIRE(vlink_carrier_dial_fd(nodes[0].node, pair[0], "PT3-", NULL,
                        &bad) == VLINK_E_INVALID_ARGUMENT && !bad);
                    REQUIRE(vlink_pair_with_text_host(nodes[0].node, text, NULL, NULL, NULL, &bad) && !bad);
                }
                REQUIRE(!vlink_carrier_dial_fd(nodes[0].node, pair[0], text, id, &sessions[k]));
                if (text) vlink_free(text);
                close(pair[0]);
                close(pair[1]);
                continue;
            }
            vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
            d.transport = tcp || (race && k) ? VLINK_TRANSPORT_TCP : fallback ? VLINK_TRANSPORT_AUTO : VLINK_TRANSPORT_UDP;
            d.timeout_ms = stream ? 3000 : 90;
            d.host = hosts[k + 1];
            d.udp_port = vlink_node_udp_port(server->node);
            d.tcp_port = multi ? 0 : ports[k + 1];
            if (fallback) {
                d.udp_port = silent;
                d.udp_timeout_ms = 20;
            }
            if (race) {
                vlink_policy_input policy = {.npaths = 2, .pin = -1, .prefer = {-1}, .current_primary = -1};
                policy.paths[0].used = policy.paths[1].used = 1;
                policy.paths[0].kind = VLINK_PATH_LAN;
                policy.paths[1].kind = k ? VLINK_PATH_TCP : VLINK_PATH_IPV6;
                vlink_endpoint ep[3] = {{.family = VLINK_IPV6, .address = {[15] = 1}, .port = silent},
                                        {.family = VLINK_IPV6, .address = {[15] = 1}, .port = k ? d.tcp_port : d.udp_port}};
                const char *id = vlink_node_public_key(server->node);
                if (!round) {
                    REQUIRE(vlink_dial_race_open(nodes[0].node, id, &policy, ep, 2000, &pending[k]) == VLINK_E_NOT_PAIRED);
                } else {
                    if (round == 1 && !k) {
                        vlink_dial_race *tmp = NULL;
                        vlink_endpoint duplicate[2] = {ep[0], ep[0]};
                        REQUIRE(vlink_dial_race_open(nodes[0].node, id, &policy, duplicate, 2000, &tmp)
                                == VLINK_E_INVALID_ARGUMENT && !tmp);
                        REQUIRE(!vlink_dial_race_open(nodes[0].node, id, &policy, ep, 50, &tmp));
                        REQUIRE(!pump(nodes, &now, 51));
                        REQUIRE(vlink_dial_race_take(tmp, &sessions[k], NULL) == VLINK_E_TIMEOUT);
                        vlink_dial_race_close(tmp);
                        REQUIRE(!vlink_dial_race_open(nodes[0].node, id, &policy, ep, 2000, &tmp));
                        vlink_dial_race_close(tmp);
                        REQUIRE(!pump(nodes, &now, 3));
                    }
                    if (!k && round <= 2) {
                        REQUIRE(!vlink_node_set_activity(nodes[0].node, VLINK_ACTIVITY_INTERACTIVE));
                        REQUIRE(!vlink_node_set_network(nodes[0].node, VLINK_NET_METERED | VLINK_NET_CONSTRAINED));
                        policy.npaths = 3;
                        policy.paths[2].used = 1;
                        policy.paths[2].kind = VLINK_PATH_TCP;
                        policy.paths[2].cost_metered = round == 2;
                        ep[2] = ep[1];
                        ep[2].port = d.tcp_port;
                    }
                    REQUIRE(!vlink_dial_race_open(nodes[0].node, id, &policy, ep, 2000, &pending[k]));
                    REQUIRE(vlink_dial_race_take(pending[k], &sessions[k], NULL) == VLINK_E_WOULD_BLOCK);
                    continue;
                }
            }
            if (!round) {
                char *text = vlink_pairing_text(server->node, 60);
                REQUIRE(text);
                if (hosts[k + 1][0] == ':') {
                    REQUIRE(!strncmp(text, "PT4-", 4));
                    d.host = NULL;
                    if (!fallback) d.udp_port = 0;
                }
                d.pairing_text = text;
                vlink_result result = vlink_dial(nodes[0].node, &d, &sessions[k]);
                vlink_free(text);
                REQUIRE(!result);
            } else {
                REQUIRE(!vlink_dial_peer(nodes[0].node, vlink_node_public_key(server->node), &d, &sessions[k]));
            }
        }
        if (race && round) {
            REQUIRE(!pump(nodes, &now, 250));
            REQUIRE(!nodes[1].accepted && !nodes[2].accepted);
            for (int t = 0; t < 100 && (pending[0] || pending[1]); t++) {
                REQUIRE(!pump(nodes, &now, 5));
                for (int k = 0; k < 2; k++) {
                    if (!pending[k]) continue;
                    int index = -1;
                    vlink_result result = vlink_dial_race_take(pending[k], &sessions[k], &index);
                    if (result == VLINK_E_WOULD_BLOCK) continue;
                    REQUIRE(!result && index == 1 && vlink_session_get_state(sessions[k]) == VLINK_OPEN);
                    vlink_session *dup = NULL;
                    REQUIRE(vlink_dial_race_take(pending[k], &dup, NULL) == VLINK_E_CLOSED && !dup);
                    vlink_dial_race_close(pending[k]);
                    pending[k] = NULL;
                }
            }
            REQUIRE(!pending[0] && !pending[1]);
        }
        REQUIRE(!pump(nodes, &now, 30));
        /* A dialer can open before the final handshake bytes reach its peer.
         * Give kernel delivery the same bounded wall time on UDP and TCP.
         * Keep the existing UDP budget of 30 + 50 virtual ms: a delayed
         * loopback delivery must not count as five ms per scheduler wake. */
        for (int t = 0; t < 200; t++) {
            if (nodes[0].opened == 2 * (round + 1) && nodes[1].opened == round + 1 &&
                nodes[2].opened == round + 1) break;
            usleep(1000);
            if (stream || t % 4 == 3) {
                REQUIRE(!pump(nodes, &now, stream ? 5 : 1));
            } else {
                for (int i = 0; i < 3; i++) REQUIRE(!vlink_poll(nodes[i].node, 0) && !nodes[i].errors);
            }
        }
        if (nodes[0].opened != 2 * (round + 1))
            fprintf(stderr, "%s opened=%u/%u/%u closed=%u/%u/%u\n", mode, nodes[0].opened, nodes[1].opened,
                    nodes[2].opened, nodes[0].closed, nodes[1].closed, nodes[2].closed);
        REQUIRE(nodes[0].opened == 2 * (round + 1));
        vlink_path_snapshot before[2][2], received[2][2];
        if (multi) {
            if (platform && !round) {
                int idle[2];
                REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, idle));
                REQUIRE(vlink_carrier_attach_fd(sessions[0], idle[0]) == VLINK_E_INVALID_ARGUMENT);
                REQUIRE(!fcntl(idle[0], F_SETFL, O_NONBLOCK));
                REQUIRE(!vlink_carrier_attach_fd(sessions[0], idle[0]));
                close(idle[0]);
                REQUIRE(!pump(nodes, &now, 5));
                REQUIRE(vlink_session_prefer_tcp(sessions[0], 1) < 0);
                now += 1500;
                REQUIRE(!pump(nodes, &now, 3));
                REQUIRE(vlink_node_watches(nodes[0].node, NULL, 0) == 1);
                REQUIRE(vlink_session_get_state(sessions[0]) == VLINK_OPEN);
                close(idle[1]);
                /* A connected stream to a different session cannot validate. */
                REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, idle));
                for (int j = 0; j < 2; j++) REQUIRE(!fcntl(idle[j], F_SETFL, O_NONBLOCK));
                REQUIRE(!vlink_carrier_attach_fd(sessions[0], idle[0]));
                REQUIRE(!vlink_carrier_attach_fd(nodes[2].accepted, idle[1]));
                close(idle[0]);
                close(idle[1]);
                REQUIRE(!pump(nodes, &now, 25));
                REQUIRE(!vlink_session_path_validated(sessions[0], 1));
                REQUIRE(!vlink_session_path_validated(nodes[2].accepted, 1));
                now += 1500;
                REQUIRE(!pump(nodes, &now, 5));
                REQUIRE(vlink_node_watches(nodes[0].node, NULL, 0) == 1);
                REQUIRE(vlink_node_watches(nodes[2].node, NULL, 0) == 1);
            } else if (!round) {
                /* A TCP handshake alone must not authorize a second path. */
                uint16_t port = loopback_port(SOCK_STREAM, &sink);
                REQUIRE(port && !listen(sink, 1));
                vlink_endpoint idle = {.family = VLINK_IPV6, .address = {[15] = 1}, .port = port};
                REQUIRE(!vlink_session_maintain_tcp(sessions[0], &idle));
                for (int t = 0; t < 100 && vlink_session_path_count(sessions[0]) < 2; t++) {
                    REQUIRE(!pump(nodes, &now, 2));
                    usleep(1000);
                }
                REQUIRE(vlink_session_path_count(sessions[0]) == 2);
                REQUIRE(!vlink_session_path_validated(sessions[0], 1));
                REQUIRE(vlink_session_prefer_tcp(sessions[0], 1) < 0);
                REQUIRE(vlink_session_set_redundant(sessions[0], 1, VLINK_PATH_TCP_ID) < 0);
                now += 1500;
                REQUIRE(!pump(nodes, &now, 2));
                REQUIRE(vlink_node_watches(nodes[0].node, NULL, 0) == 1);
                REQUIRE(vlink_session_get_state(sessions[0]) == VLINK_OPEN);
                vlink_session_drop_tcp(sessions[0]);
                close(sink);
                sink = -1;
            }
            for (int k = 0; k < 2; k++) {
                vlink_endpoint ep = {.family = VLINK_IPV6, .address = {[15] = 1}, .port = ports[k + 1]};
                if (platform) {
                    int pair[2];
                    if (!k) {
                        int listener;
                        uint16_t port = loopback_port(SOCK_STREAM, &listener);
                        REQUIRE(port && !listen(listener, 1));
                        struct sockaddr_in6 addr = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback,
                                                    .sin6_port = htons(port)};
                        pair[0] = socket(AF_INET6, SOCK_STREAM, 0);
                        REQUIRE(pair[0] >= 0 && !connect(pair[0], (struct sockaddr *)&addr, sizeof addr));
                        pair[1] = accept(listener, NULL, NULL);
                        REQUIRE(pair[1] >= 0);
                        close(listener);
                    } else REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                    for (int j = 0; j < 2; j++) REQUIRE(!fcntl(pair[j], F_SETFL, O_NONBLOCK));
                    REQUIRE(!vlink_carrier_attach_fd(sessions[k], pair[0]));
                    REQUIRE(!vlink_carrier_attach_fd(nodes[k+1].accepted, pair[1]));
                    REQUIRE(vlink_carrier_attach_fd(sessions[k], pair[0]) == VLINK_E_WOULD_BLOCK);
                    close(pair[0]);
                    close(pair[1]);
                    ep.port = 1;
                } else REQUIRE(!vlink_session_maintain_tcp(sessions[k], &ep));
                REQUIRE(vlink_session_maintain_tcp(sessions[k], &ep) == VLINK_E_WOULD_BLOCK);
                REQUIRE(vlink_session_set_redundant(sessions[k], 1, VLINK_PATH_TCP_ID) < 0);
            }
            for (int t = 0; t < 100; t++) {
                REQUIRE(!pump(nodes, &now, 5));
                if (vlink_session_path_validated(sessions[0], 1) && vlink_session_path_validated(sessions[1], 1)) break;
                usleep(1000);
            }
            for (int k = 0; k < 2; k++) {
                REQUIRE(!vlink_session_set_redundant(sessions[k], 1, VLINK_PATH_TCP_ID));
                for (int i = 0; i < 2; i++) {
                    REQUIRE(!vlink_session_path_snapshot(sessions[k], i, &before[k][i]));
                    REQUIRE(!vlink_session_path_snapshot(nodes[k+1].accepted, i, &received[k][i]));
                    REQUIRE(before[k][i].validated && before[k][i].active == !i);
                    REQUIRE(before[k][i].id == (i ? VLINK_PATH_TCP_ID : 0));
                }
            }
        }
        REQUIRE(vlink_node_watches(nodes[0].node, NULL, 0) == (callbacks || apple ? 0 : external || race ? 2 : stream ? 3 : 1));
        if (race && round && round <= 2) {
            vlink_node *client = nodes[0].node;
            REQUIRE(vlink_session_path_count(sessions[0]) == 1);
            REQUIRE(!vlink_node_set_network(client, VLINK_NET_LOW_POWER));
            REQUIRE(!pump(nodes, &now, 50));
            REQUIRE(vlink_session_path_count(sessions[0]) == 1);
            REQUIRE(!vlink_node_set_network(client, VLINK_NET_CHANGED | VLINK_NET_METERED));
            REQUIRE(!pump(nodes, &now, 30));
            if (round == 1) {
                vlink_path_quality q = {0};
                for (int t = 0; t < 100; ++t) {
                    if (!vlink_session_path_quality(sessions[0], 1, &q) && q.warm) break;
                    usleep(1000);
                    REQUIRE(!pump(nodes, &now, 5));
                }
                REQUIRE(q.warm && q.id == VLINK_PATH_TCP_ID);
                REQUIRE(!vlink_session_prefer_tcp(sessions[0], 1));
                REQUIRE(!vlink_node_set_network(client, VLINK_NET_UNAVAILABLE));
                REQUIRE(!vlink_node_set_network(client, VLINK_NET_METERED));
                REQUIRE(!vlink_session_path_quality(sessions[0], 1, &q) && q.active && !q.warm);
                vlink_session_drop_tcp(nodes[1].accepted);
                for (int t = 0; t < 100 && vlink_session_path_validated(sessions[0], 1); t++) {
                    usleep(1000);
                    REQUIRE(!pump(nodes, &now, 3));
                }
                REQUIRE(!pump(nodes, &now, 1200));
                REQUIRE(!vlink_session_path_quality(sessions[0], 0, &q) && q.warm && q.active);
                REQUIRE(vlink_node_watches(client, NULL, 0) == 2);
                REQUIRE(vlink_next_timeout_ms(client) != 0);
                REQUIRE(!pump(nodes, &now, 3900));
                for (int t = 0; t < 100 && !vlink_session_path_validated(sessions[0], 1); t++) {
                    usleep(1000);
                    REQUIRE(!pump(nodes, &now, 3));
                }
                REQUIRE(!vlink_session_path_quality(sessions[0], 1, &q) && q.warm);
            } else REQUIRE(vlink_session_path_count(sessions[0]) == 1);
            REQUIRE(!vlink_node_set_activity(client, VLINK_ACTIVITY_DEFAULT));
            REQUIRE(!vlink_node_set_network(client, 0));
        }
        if (!round && !stream) {
            int count = vlink_session_path_count(sessions[0]);
            REQUIRE(vlink_session_path_add(sessions[0], "bad::ip", 1234, 7) < 0);
            if (!mixed) REQUIRE(vlink_session_path_add(sessions[0],
                hosts[0][0] == ':' ? "127.0.0.1" : "::1", 1234, 7) < 0);
            REQUIRE(vlink_session_path_count(sessions[0]) == count);
        }
        if (!round) {
            pinned = sessions[0];
            REQUIRE(!vlink_session_retain(pinned));
        }
        for (int k = 0; k < 2; k++) {
            REQUIRE(nodes[k + 1].accepted && nodes[k + 1].opened == round + 1);
            for (unsigned j = 0; j < 24; j++) {
                unsigned value = round * 48 + k * 24 + j;
                REQUIRE(!vlink_session_send_message_ex(sessions[k], VLINK_MSG_INPUT, &value, sizeof value));
            }
        }
        REQUIRE(!pump(nodes, &now, 12));
        /* A virtual clock tick does not guarantee kernel delivery, including
         * loopback UDP. Bound the extra wait across the whole batch. */
        unsigned waits = 0;
        for (unsigned j = 0; j < 24; j++) {
            if (j == 16) REQUIRE(!pump(nodes, &now, 5));
            for (int k = 0; k < 2; k++) {
                unsigned value = 0;
                size_t n;
                for (;;) {
                    vlink_result r = vlink_session_recv_message_ex(nodes[k + 1].accepted, NULL,
                                                                   &value, sizeof value, &n);
                    if (r == VLINK_OK) break;
                    REQUIRE(r == VLINK_E_WOULD_BLOCK && waits < 199);
                    waits++;
                    usleep(1000);
                    REQUIRE(!pump(nodes, &now, 5));
                }
                REQUIRE(n == sizeof value && value == round * 48 + k * 24 + j);
            }
        }
        if (multi) {
            REQUIRE(!pump(nodes, &now, 10));
            for (int k = 0; k < 2; k++) {
                vlink_session *rx = nodes[k + 1].accepted;
                for (int i = 0; i < 2; i++) {
                    vlink_path_snapshot after, peer;
                    REQUIRE(!vlink_session_path_snapshot(sessions[k], i, &after));
                    REQUIRE(!vlink_session_path_snapshot(rx, i, &peer));
                    REQUIRE(after.sent_packets > before[k][i].sent_packets);
                    for (int t = 0; t < 100 && peer.received_packets == received[k][i].received_packets; t++) {
                        usleep(1000);
                        REQUIRE(!pump(nodes, &now, 2));
                        REQUIRE(!vlink_session_path_snapshot(rx, i, &peer));
                    }
                    REQUIRE(peer.received_packets > received[k][i].received_packets);
                }
                REQUIRE(!vlink_session_prefer_tcp(sessions[k], 1));
                vlink_session_drop_tcp(rx); /* remote loss must not cancel local retry */
            }
            for (int t = 0; t < 100; t++) {
                REQUIRE(!pump(nodes, &now, 3));
                if (!vlink_session_path_validated(sessions[0], 1) && !vlink_session_path_validated(sessions[1], 1)) break;
                usleep(1000);
            }
            for (int k = 0; k < 2; k++) {
                vlink_path_snapshot udp;
                REQUIRE(!vlink_session_path_validated(sessions[k], 1));
                REQUIRE(!vlink_session_path_snapshot(sessions[k], 0, &udp) && udp.active);
                REQUIRE(!vlink_session_send_message_ex(sessions[k], VLINK_MSG_INPUT, "udp", 3));
            }
            REQUIRE(!pump(nodes, &now, 20));
            for (int k = 0; k < 2; k++) {
                REQUIRE(expect_marker(nodes, &now, k, "udp"));
                REQUIRE(!vlink_session_path_validated(sessions[k], 1));
            }
            now += 1000;
            if (platform) {
                REQUIRE(!pump(nodes, &now, 2));
                REQUIRE(vlink_node_watches(nodes[0].node, NULL, 0) == 1);
                for (int k = 0; k < 2; k++) {
                    pipe_end *a = &pipes[2*k], *b = a + 1;
                    a->peer = b;
                    b->peer = a;
                    vlink_carrier_io tx = {a, pipe_read, pipe_write, pipe_close};
                    vlink_carrier_io rx = {b, pipe_read, pipe_write, pipe_close};
                    REQUIRE(!vlink_carrier_attach_io(sessions[k], &tx));
                    REQUIRE(vlink_carrier_attach_io(sessions[k], &rx) == VLINK_E_WOULD_BLOCK && !b->closes);
                    REQUIRE(!vlink_carrier_attach_io(nodes[k+1].accepted, &rx));
                    REQUIRE(vlink_session_prefer_tcp(sessions[k], 1) < 0);
                }
            }
            for (int t = 0; t < 100; t++) {
                REQUIRE(!pump(nodes, &now, 5));
                if (vlink_session_path_validated(sessions[0], 1) && vlink_session_path_validated(sessions[1], 1)) break;
                usleep(1000);
            }
            for (int k = 0; k < 2; k++) {
                REQUIRE(vlink_session_path_count(sessions[k]) == 2 && vlink_session_path_validated(sessions[k], 1));
                REQUIRE(!vlink_session_prefer_tcp(sessions[k], 1));
                if (platform) {
                    REQUIRE(!vlink_session_path_snapshot(sessions[k], 1, &before[k][1]) && before[k][1].active);
                    REQUIRE(!vlink_session_path_snapshot(nodes[k+1].accepted, 1, &received[k][1]));
                }
                REQUIRE(!vlink_session_send_message_ex(sessions[k], VLINK_MSG_INPUT, "tcp", 3));
            }
            REQUIRE(!pump(nodes, &now, 20));
            for (int k = 0; k < 2; k++) {
                char value[4];
                size_t size;
                REQUIRE(expect_marker(nodes, &now, k, "tcp"));
                if (platform) {
                    vlink_path_snapshot tx, rx;
                    REQUIRE(!vlink_session_path_snapshot(sessions[k], 1, &tx) && tx.sent_packets > before[k][1].sent_packets);
                    REQUIRE(!vlink_session_path_snapshot(nodes[k+1].accepted, 1, &rx) && rx.received_packets > received[k][1].received_packets);
                }
                REQUIRE(vlink_session_recv_message_ex(nodes[k+1].accepted, NULL, value, sizeof value, &size) == VLINK_E_WOULD_BLOCK);
                REQUIRE(nodes[k+1].opened == round + 1 && nodes[k+1].closed == round);
            }
            REQUIRE(nodes[0].opened == 2 * (round + 1) && nodes[0].closed == 2 * round);
        }
        for (int k = 0; k < 2; k++) {
            vlink_session_close(sessions[k]);
            vlink_session_close(nodes[k + 1].accepted);
        }
        REQUIRE(!pump(nodes, &now, 5));
        REQUIRE(vlink_session_get_state(pinned) == VLINK_CLOSED);
#ifdef TEST_APPLE_STREAM
        if (apple) {
            for (int j = 0; j < 4; j++) {
                REQUIRE(CFReadStreamGetStatus(inputs[j]) == kCFStreamStatusClosed);
                REQUIRE(CFWriteStreamGetStatus(outputs[j]) == kCFStreamStatusClosed);
                CFRelease(inputs[j]);
                CFRelease(outputs[j]);
            }
        }
#endif
        if (callbacks || platform) {
            for (int j = 0; j < 4; j++) REQUIRE(pipes[j].closes == 1);
            if (callbacks) REQUIRE(pipes[0].blocked && pipes[2].blocked);
        }
        for (int k = 0; k < 3; k++) {
            REQUIRE(nodes[k].opened == nodes[k].closed);
            REQUIRE(vlink_node_watches(nodes[k].node, NULL, 0) == (external ? 0 : ports[k] ? 2 : 1));
        }
        now += 101;
    }
    REQUIRE(!vlink_session_release(pinned));
    REQUIRE(vlink_node_peer_count(nodes[0].node) == 2);
    if (recover) {
        endpoint *server = &nodes[1];
        vlink_node *client = nodes[0].node;
        char id[65];
        memcpy(id, vlink_node_public_key(server->node), sizeof id);
        vlink_policy_input policy = {.npaths = 1, .pin = -1, .prefer = {-1}, .current_primary = -1};
        policy.paths[0].used = 1;
        policy.paths[0].kind = VLINK_PATH_TCP;
        vlink_endpoint ep = {.family = VLINK_IPV6, .address = {[15] = 1}, .port = ports[1]};
        vlink_link *link = NULL, *duplicate = NULL;
        vlink_link_status status;
        REQUIRE(!vlink_link_open(client, id, &policy, &ep, 5000, &link));
        REQUIRE(vlink_link_open(client, id, &policy, &ep, 5000, &duplicate) == VLINK_E_WOULD_BLOCK && !duplicate);
        REQUIRE(!vlink_link_get(link, &status) && status.state == VLINK_LINK_CONNECTING && !status.session);
        for (round = 0; round <= rounds; round++) {
            for (int t = 0; t < 400; t++) {
                REQUIRE(!pump(nodes, &now, 5));
                REQUIRE(!vlink_link_get(link, &status));
                if (status.state == VLINK_LINK_ONLINE && server->accepted &&
                    vlink_session_get_state(server->accepted) == VLINK_OPEN) break;
                if (t > 10) usleep(1000);
            }
            REQUIRE(status.state == VLINK_LINK_ONLINE && status.generation == round + 1 && status.candidate == 0);
            REQUIRE(status.session && server->accepted && !status.result);
            REQUIRE(vlink_link_update(link, &policy, &ep) == VLINK_E_WOULD_BLOCK);
            REQUIRE(!vlink_session_send_message_ex(status.session, VLINK_MSG_INPUT, "new", 3));
            REQUIRE(expect_marker(nodes, &now, 0, "new"));
            if (round == rounds) break;
            vlink_session *old = status.session;
            REQUIRE(!vlink_session_retain(old));
            REQUIRE(!vlink_session_send_message_ex(old, VLINK_MSG_INPUT, "old", 3));
            vlink_node_close(server->node);
            server->node = NULL;
            server->accepted = NULL;
            for (int t = 0; t < 100; t++) {
                REQUIRE(!vlink_poll(client, 0));
                now++;
                REQUIRE(!vlink_link_get(link, &status));
                if (status.state == VLINK_LINK_RECOVERING) break;
                usleep(1000);
            }
            REQUIRE(status.state == VLINK_LINK_RECOVERING && status.generation == round + 1 && !status.session);
            REQUIRE(vlink_session_get_state(old) == VLINK_CLOSED && !vlink_session_release(old));
            for (int t = 0; t < 10; t++) { REQUIRE(!vlink_poll(client, 0)); now++; }
            vlink_options opts = VLINK_OPTIONS_INIT;
            opts.config.bind_addr = "::1";
            opts.config.identity_home = server->dir;
            opts.config.now_ms = clock_ms;
            opts.config.now_ctx = &now;
            if (!(round % 2)) {
                uint16_t previous = ep.port;
                for (int i = 0; i < 8 && ep.port == previous; i++) ep.port = loopback_port(SOCK_STREAM, NULL);
                REQUIRE(ep.port && ep.port != previous);
            }
            opts.config.tcp_port = ep.port;
            REQUIRE(!vlink_open(&opts, &server->node));
            REQUIRE(!strcmp(id, vlink_node_public_key(server->node)));
            vlink_node_set_accept(server->node, accept_one, server);
            if (!(round % 2)) {
                REQUIRE(vlink_link_update(link, &policy, NULL) == VLINK_E_INVALID_ARGUMENT);
                REQUIRE(!vlink_link_update(link, &policy, &ep));
            } else now += 300;
        }
        REQUIRE(!vlink_node_forget_peer(client, id));
        vlink_session_close(status.session);
        REQUIRE(!pump(nodes, &now, 5));
        REQUIRE(!vlink_link_get(link, &status) && status.state == VLINK_LINK_STOPPED);
        REQUIRE(status.result == VLINK_E_NOT_PAIRED && !status.session);
        vlink_link_close(link);
        policy.paths[0].kind = VLINK_PATH_IPV6;
        ep.port = loopback_port(SOCK_DGRAM, &sink);
        REQUIRE(ep.port);
        const char *other = vlink_node_public_key(nodes[2].node);
        REQUIRE(!vlink_link_open(client, other, &policy, &ep, 100, &link));
        now += 80;
        REQUIRE(!vlink_link_update(link, &policy, &ep));
        now += 20;
        REQUIRE(!pump(nodes, &now, 1));
        REQUIRE(!vlink_link_get(link, &status) && status.state == VLINK_LINK_STOPPED && !status.generation);
        REQUIRE(status.result == VLINK_E_TIMEOUT && !status.session);
        vlink_link_close(link);
        REQUIRE(!vlink_link_open(client, other, &policy, &ep, 100, &link));
        REQUIRE(!vlink_node_forget_peer(client, other));
        REQUIRE(!pump(nodes, &now, 1));
        REQUIRE(!vlink_link_get(link, &status) && status.state == VLINK_LINK_STOPPED);
        REQUIRE(status.result == VLINK_E_NOT_PAIRED && !status.session); /* node frees stopped link */
        printf("ok: %u peer restarts on one link, %u authenticated generations\n", rounds, rounds + 1);
    }
    if (race) {
        /* A reachable and trusted device still must not win another ID's race. */
        vlink_policy_input policy = {.npaths = 1, .pin = -1, .prefer = {-1}, .current_primary = -1};
        policy.paths[0].used = 1;
        policy.paths[0].kind = VLINK_PATH_IPV6;
        vlink_endpoint ep = {.family = VLINK_IPV6, .address = {[15] = 1},
                             .port = vlink_node_udp_port(nodes[2].node)};
        vlink_dial_race *wrong = NULL;
        vlink_session *s = NULL;
        const char *expected = vlink_node_public_key(nodes[1].node);
        REQUIRE(!vlink_dial_race_open(nodes[0].node, expected, &policy, &ep, 2000, &wrong));
        REQUIRE(!pump(nodes, &now, 100));
        REQUIRE(vlink_dial_race_take(wrong, &s, NULL) == VLINK_E_UNREACHABLE && !s);
        REQUIRE(nodes[0].opened == 2 * rounds && nodes[0].closed == 2 * rounds);
        REQUIRE(nodes[2].accepts == rounds && nodes[2].opened == rounds);
        vlink_dial_race_close(wrong);
        ep.port = silent;
        REQUIRE(!vlink_dial_race_open(nodes[0].node, expected, &policy, &ep, 2000, &wrong));
        /* node_close must also reclaim an outstanding race and its pinned session. */
    }
    if (!strcmp(mode, "overlap")) {
        vlink_node *client = nodes[0].node, *server = nodes[1].node;
        vlink_policy_input policy = {.npaths = 2, .pin = -1, .prefer = {0, 1, -1}, .current_primary = -1};
        policy.paths[0].used = policy.paths[1].used = 1;
        policy.paths[0].kind = VLINK_PATH_LAN;
        policy.paths[1].kind = VLINK_PATH_TCP;
        vlink_endpoint ep[2] = {{.family = VLINK_IPV6, .address = {[15] = 1}, .port = vlink_node_udp_port(server)},
                                {.family = VLINK_IPV6, .address = {[15] = 1}, .port = ports[1]}};
        const char *id = vlink_node_public_key(server);
        for (round = 0; round < rounds + 3; round++) {
            unsigned before = nodes[1].accepts, auth = nodes[1].authenticated;
            vlink_dial_race *pending = NULL;
            vlink_session *winner = NULL;
            nodes[1].accepted = NULL;
            REQUIRE(!vlink_dial_race_open(client, id, &policy, ep, 2000, &pending));
            /* Exchange the UDP echo, then stall the responder until the TCP
             * connection and both first flights can be queued together. */
            REQUIRE(!vlink_poll(server, 5) && !vlink_poll(client, 5));
            now += 251;
            REQUIRE(!vlink_poll(client, 0));
            REQUIRE(vlink_node_watches(client, NULL, 0) == 2);
            REQUIRE(!vlink_poll(client, 5));
            for (int t = 0; t < 10 && vlink_node_watches(server, NULL, 0) < 3; t++) REQUIRE(!vlink_poll(server, 2));
            REQUIRE(vlink_node_watches(server, NULL, 0) == 3);
            REQUIRE(!vlink_poll(server, 2));
            REQUIRE(!pump(nodes, &now, 20));
            REQUIRE(nodes[1].accepts == before && !nodes[1].accepted && nodes[1].opened == before);
            if (round < rounds) {
                int index = -1;
                REQUIRE(!vlink_dial_race_take(pending, &winner, &index));
                REQUIRE(winner && (index == 0 || index == 1));
                REQUIRE(!vlink_session_send_message_ex(winner, VLINK_MSG_INPUT, "one", 3));
                for (int t = 0; t < 100 && !nodes[1].accepted; t++) REQUIRE(!vlink_poll(server, 2));
                REQUIRE(nodes[1].accepted && nodes[1].accepts == before + 1 && nodes[1].authenticated == auth + 1);
                REQUIRE(expect_marker(nodes, &now, 0, "one"));
                vlink_session_close(winner);
                vlink_session_close(nodes[1].accepted);
                before++;
            } else if (round == rounds + 1) {
                now += 2000;
                REQUIRE(vlink_dial_race_take(pending, &winner, NULL) == VLINK_E_TIMEOUT && !winner);
            } else if (round == rounds + 2) {
                REQUIRE(!vlink_node_forget_peer(client, id));
                REQUIRE(vlink_dial_race_take(pending, &winner, NULL) == VLINK_E_NOT_PAIRED && !winner);
            } /* round == rounds: cancel a ready but untaken winner */
            vlink_dial_race_close(pending);
            REQUIRE(!pump(nodes, &now, 8));
            REQUIRE(nodes[1].accepts == before && nodes[1].opened == before && nodes[1].closed == before);
            now += 101;
        }
        printf("ok: %u overlapping UDP/TCP races, %u authenticated accepts, 3 abandoned\n", rounds + 3, rounds);
    }
    printf("ok: %u rounds, %u encrypted sessions, %u ordered messages\n", rounds, rounds * 2, rounds * (multi ? 52 : 48));
    rc = 0;
done:
    if (sink >= 0) close(sink);
    for (int k = 0; k < 3; k++) {
        endpoint *e = &nodes[k];
        if (e->node) vlink_node_close(e->node);
        if (!e->dir[0] || strstr(e->dir, "XXXXXX")) continue;
        char file[96];
        snprintf(file, sizeof file, "%s/identity", e->dir);
        unlink(file);
        snprintf(file, sizeof file, "%s/peers", e->dir);
        unlink(file);
        rmdir(e->dir);
    }
    return rc;
}
