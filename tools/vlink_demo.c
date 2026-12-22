/*
 * vlink_demo: minimal real-device driver for veryLink.
 *
 *   vlink_demo serve  [--port N] [--identity DIR] [--name NAME]
 *                     [--service name=host:port]...
 *   vlink_demo join   <pairtext|-> [--host H] [--bench BYTES]
 *                     [--listen host:port=service] [--echo N]
 *   vlink_demo rv      --port N
 *   vlink_demo stun    --server host:port [--timeout MS]
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "path/rendezvous.h"
#include "path/stun.h"
#include "vlink/vlink.h"

#define MAX_SESS 8
#define MAX_SVC 8

typedef struct slot {
    vlink_session *s;
    int bench_acked;
    int mismatch;
    int minted; /* a fresh pairing text was issued for this session */
    uint64_t bytes;
} slot;

static slot g_slots[MAX_SESS];
static uint64_t g_now;

/* Position-dependent payload catches reordered chunks as well as bit errors. */
static uint8_t bench_byte(uint64_t pos) {
    uint64_t x = pos * UINT64_C(0x9e3779b97f4a7c15);
    return (uint8_t)((x ^ (x >> 29)) >> 27);
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static vlink_node *g_node;

typedef struct bench_timer {
    uint64_t start, progress, offset, limit;
} bench_timer;

static int bench_expired(bench_timer *timer, vlink_session *s, const char *phase) {
    uint64_t now = now_ms(), off = vlink_session_file_acked(s);
    const char *why = NULL;
    if (off > timer->offset) {
        timer->offset = off;
        timer->progress = now;
    }
    if (vlink_session_get_state(s) != VLINK_OPEN) why = "closed";
    else if (now - timer->start >= timer->limit) why = "deadline";
    else if (now - timer->progress >= 30000) why = "no-ack-progress";
    if (!why) return 0;
    fprintf(stderr, "bench %s: %s acked=%llu\n", phase, why, (unsigned long long)off);
    return 1;
}

static void mint_pair_text(void) {
    char *fresh;
    if (!g_node) return;
    fresh = vlink_pairing_text(g_node, 120);
    if (fresh) {
        printf("PAIRTEXT %s\n", fresh);
        fflush(stdout);
        vlink_free(fresh);
    }
}

static void on_accept(void *ctx, vlink_session *session) {
    int i;
    (void)ctx;
    for (i = 0; i < MAX_SESS; i++) {
        if (g_slots[i].s == NULL || vlink_session_get_state(g_slots[i].s) == VLINK_CLOSED) {
            if (vlink_session_retain(session) != 0) return;
            if (g_slots[i].s) (void)vlink_session_release(g_slots[i].s);
            g_slots[i].s = session;
            g_slots[i].bench_acked = 0;
            g_slots[i].mismatch = 0;
            g_slots[i].minted = 0;
            g_slots[i].bytes = 0;
            printf("ACCEPT slot=%d\n", i);
            fflush(stdout);
            g_slots[i].minted = 0;
            return;
        }
    }
    printf("ACCEPT-REFUSED (full)\n");
}

static void on_state(void *ctx, vlink_session *session, vlink_session_state st, const char *why) {
    (void)ctx;
    (void)session;
    if (st == VLINK_OPEN) printf("OPEN\n");
    else if (st == VLINK_CLOSED) printf("CLOSED %s\n", why ? why : "");
    fflush(stdout);
}

static int serve(int argc, char **argv) {
    vlink_config cfg;
    vlink_node *node;
    char err[128];
    char *text;
    int i;
    uint16_t port = 0;
    uint16_t tcp_port = 0;
    uint64_t pair_every_ms = 120000;
    const char *identity = ".vlink-demo-serve";
    const char *name = "vlink-serve";
    char svc[MAX_SVC][160];
    int nsvc = 0;
    uint64_t t0;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--tcp-port") == 0 && i + 1 < argc)
            tcp_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--pair-every") == 0 && i + 1 < argc)
            pair_every_ms = (uint64_t)atoi(argv[++i]) * 1000ull;
        else if (strcmp(argv[i], "--identity") == 0 && i + 1 < argc) identity = argv[++i];
        else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) name = argv[++i];
        else if (strcmp(argv[i], "--service") == 0 && i + 1 < argc) {
            if (nsvc < MAX_SVC) snprintf(svc[nsvc++], sizeof svc[0], "%s", argv[++i]);
        }
    }

    memset(&cfg, 0, sizeof cfg);
    cfg.identity_home = identity;
    cfg.identity_name = name;
    cfg.listen_port = port;
    cfg.tcp_port = tcp_port;
    node = vlink_node_open(&cfg, err, sizeof err);
    if (!node) {
        fprintf(stderr, "open failed: %s\n", err);
        return 1;
    }
    g_node = node;
    vlink_node_set_accept(node, on_accept, node);
    for (i = 0; i < nsvc; i++) {
        char spec[160];
        char *eq;
        char *colon;
        snprintf(spec, sizeof spec, "%s", svc[i]);
        eq = strchr(spec, '=');
        if (!eq) continue;
        *eq = 0;
        colon = strrchr(eq + 1, ':');
        if (!colon) continue;
        *colon = 0;
        if (vlink_forward_add(node, spec, eq + 1, (uint16_t)atoi(colon + 1)) != NULL) {
            fprintf(stderr, "forward %s failed\n", spec);
            continue;
        }
        /* Real deployments should pin the peer key; the demo allows any
         * paired peer so it can be driven from the command line. */
        (void)vlink_forward_allow(node, spec, NULL);
        printf("SERVICE %s -> %s:%s\n", spec, eq + 1, colon + 1);
    }

    text = vlink_pairing_text(node, 120);
    printf("PUB %s\n", vlink_node_public_key(node));
    printf("UDP %s\n", vlink_local_port(node));
    if (vlink_node_tcp_port(node)) printf("TCP %u\n", (unsigned)vlink_node_tcp_port(node));
    if (text) {
        printf("PAIRTEXT %s\n", text);
        vlink_free(text);
    }
    fflush(stdout);

    t0 = now_ms();
    {
        uint64_t pt_at = now_ms();
        for (;;) {
            int k;
            (void)vlink_poll(node, 1);
            /* The pairing secret is one-time: mint a fresh text periodically so
             * a tester always has a usable one. */
            if (pair_every_ms && now_ms() - pt_at >= pair_every_ms) {
                char *fresh;
                pt_at = now_ms();
                fresh = vlink_pairing_text(node, 120);
                if (fresh) {
                    printf("PAIRTEXT %s\n", fresh);
                    fflush(stdout);
                    vlink_free(fresh);
                }
            }
        for (k = 0; k < MAX_SESS; k++) {
            uint8_t type = 0;
            static uint8_t buf[VLINK_MESSAGE_MAX];
            size_t n;
            if (!g_slots[k].s) continue;
            if (vlink_session_get_state(g_slots[k].s) == VLINK_CLOSED) {
                (void)vlink_session_release(g_slots[k].s);
                g_slots[k].s = NULL;
                continue;
            }
            if (!g_slots[k].minted && vlink_session_get_state(g_slots[k].s) == VLINK_OPEN) {
                /* The one-time secret is consumed when the session opens: issue
                 * the next text now, so a tester always has a usable one. */
                g_slots[k].minted = 1;
                mint_pair_text();
            }
            while (vlink_session_recv_message_ex(g_slots[k].s, &type, buf, sizeof buf, &n) == VLINK_OK) {
                if (type == VLINK_MSG_TEXT) {
                    (void)vlink_session_send_message(g_slots[k].s, VLINK_MSG_TEXT, buf, n);
                }
            }
            for (;;) {
                size_t fn = vlink_session_file_read(g_slots[k].s, buf, sizeof buf);
                if (!fn) break;
                for (size_t j = 0; j < fn; j++) {
                    if (buf[j] != bench_byte(g_slots[k].bytes + j)) g_slots[k].mismatch = 1;
                }
                g_slots[k].bytes += fn;
            }
            if (vlink_session_file_eof(g_slots[k].s) && !g_slots[k].bench_acked) {
                char ack[64];
                /* The loop above drains through EOF before acknowledging. */
                int an = snprintf(ack, sizeof ack, "%s %llu",
                                  g_slots[k].mismatch ? "BENCHBAD" : "BENCHOK2",
                                  (unsigned long long)g_slots[k].bytes);
                const char *err = vlink_session_send_message(g_slots[k].s, VLINK_MSG_TEXT, ack, (size_t)an);
                if (err) {
                    if (strcmp(err, "busy") != 0) {
                        fprintf(stderr, "bench ack failed: %s\n", err);
                        vlink_session_close(g_slots[k].s);
                    }
                    continue;
                }
                g_slots[k].bench_acked = 1;
                printf("BENCH-EOF bytes=%llu\n", (unsigned long long)g_slots[k].bytes);
                fflush(stdout);
            }
        }
        if (now_ms() - t0 > 1000) {
            g_now = now_ms(); /* keep the symbol referenced for debug builds */
            t0 = g_now;
            {
                int q;
                /* Per slot: a summed total mixes sessions and looks like
                 * duplicated bytes when it is not. */
                for (q = 0; q < MAX_SESS; q++) {
                    if (g_slots[q].s && g_slots[q].bytes)
                        printf("GOT slot=%d bytes=%llu\n", q, (unsigned long long)g_slots[q].bytes);
                }
                fflush(stdout);
                {
                    int q;
                    char js[256];
                    for (q = 0; q < MAX_SESS; q++) {
                        if (!g_slots[q].s) continue;
                        if (vlink_session_shadow_json(g_slots[q].s, js, sizeof js) > 0) {
                            printf("SRVSTAT %d %s\n", q, js);
                            fflush(stdout);
                        }
                    }
                }
            }
        }
    }
}
}

static char *read_stdin_line(void) {
    static char buf[4096];
    if (!fgets(buf, sizeof buf, stdin)) return NULL;
    buf[strcspn(buf, "\r\n")] = 0;
    return buf;
}

static int join(int argc, char **argv) {
    vlink_config cfg;
    vlink_node *node;
    vlink_session *s = NULL;
    char err[128];
    char *text;
    const char *host = NULL;
    int use_tcp = 0;
    int use_auto = 0;
    int attach_tcp = 0;
    int prefer_tcp = 0;
    uint32_t kill_carrier_after = 0;
    int carrier_killed = 0;
    uint32_t auto_timeout = 2000;
    uint32_t settle_ms = 1500;
    uint16_t tcp_port = 0;
    uint16_t udp_port = 0;
    size_t bench = 0;
    uint64_t bench_timeout = 600000;
    int echo_rounds = 5;
    int have_echo = 0;
    const char *listen_spec = NULL;
    int i;
    uint64_t t0;

    if (argc < 3) {
        fprintf(stderr, "join needs a pairing text (or -)\n");
        return 2;
    }
    text = strcmp(argv[2], "-") == 0 ? read_stdin_line() : argv[2];
    if (!text) {
        fprintf(stderr, "no pairing text\n");
        return 2;
    }
    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) host = argv[++i];
        else if (strcmp(argv[i], "--tcp") == 0) use_tcp = 1;
        else if (strcmp(argv[i], "--auto") == 0) use_auto = 1;
        else if (strcmp(argv[i], "--attach-tcp") == 0) attach_tcp = 1;
        else if (strcmp(argv[i], "--prefer-tcp") == 0) prefer_tcp = 1;
        else if (strcmp(argv[i], "--kill-carrier-after") == 0 && i + 1 < argc)
            kill_carrier_after = (uint32_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--udp-port") == 0 && i + 1 < argc)
            udp_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--auto-timeout") == 0 && i + 1 < argc)
            auto_timeout = (uint32_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--settle") == 0 && i + 1 < argc)
            settle_ms = (uint32_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--tcp-port") == 0 && i + 1 < argc)
            tcp_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--bench-timeout") == 0 && i + 1 < argc)
            bench_timeout = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--bench") == 0 && i + 1 < argc)
            bench = (size_t)strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--echo") == 0 && i + 1 < argc) {
            echo_rounds = atoi(argv[++i]);
            have_echo = 1;
        } else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) listen_spec = argv[++i];
    }
    (void)have_echo;

    memset(&cfg, 0, sizeof cfg);
    cfg.identity_home = ".vlink-demo-join";
    cfg.identity_name = "vlink-join";
    node = vlink_node_open(&cfg, err, sizeof err);
    if (!node) {
        fprintf(stderr, "open failed: %s\n", err);
        return 1;
    }

    if (use_auto) {
        int used_tcp = 0;
        const char *e = vlink_pair_with_text_auto(node, text, host, udp_port, tcp_port,
                                                  auto_timeout, settle_ms, &used_tcp, on_state,
                                                  NULL, &s);
        if (e != NULL) {
            fprintf(stderr, "auto pair failed: %s\n", e);
            return 1;
        }
        printf("CARRIER %s\n", used_tcp ? "tcp" : "udp");
        fflush(stdout);
    } else if (use_tcp) {
        const char *e = vlink_pair_with_text_tcp(node, text, host, tcp_port, on_state, NULL, &s);
        if (e != NULL) {
            fprintf(stderr, "tcp pair failed: %s\n", e);
            return 1;
        }
    } else if (vlink_pair_with_text_port(node, text, host, udp_port, on_state, NULL, &s) !=
               NULL) {
        fprintf(stderr, "pair failed\n");
        return 1;
    }

    if (!use_auto) {
        t0 = now_ms();
        while (now_ms() - t0 < 10000) {
            (void)vlink_poll(node, 20);
            if (s && vlink_session_get_state(s) == VLINK_OPEN) break;
            if (s && vlink_session_get_state(s) == VLINK_CLOSED) {
                fprintf(stderr, "closed during connect\n");
                return 1;
            }
        }
    }

    if (attach_tcp) {
        /* Second carrier for the same session: no new handshake, traffic
         * follows the connection's transmit path. */
        const char *e = vlink_session_attach_tcp(node, s, host, tcp_port);
        if (e != NULL && !(use_auto && strcmp(e, "busy") == 0)) {
            fprintf(stderr, "attach failed: %s\n", e);
            return 1;
        }
        if (prefer_tcp && vlink_session_prefer_tcp(s, 1) != 0) {
            fprintf(stderr, "prefer-tcp failed\n");
            return 1;
        }
        printf("ATTACH tcp%s\n", prefer_tcp ? " (preferred)" : "");
        fflush(stdout);
        /* Let the new path settle (probe/validation, first ACK). */
        t0 = now_ms();
        while (now_ms() - t0 < 600) (void)vlink_poll(node, 20);
    }
    if (!s || vlink_session_get_state(s) != VLINK_OPEN) {
        fprintf(stderr, "no session\n");
        return 1;
    }

    if (listen_spec) {
        char spec[256];
        char *eq, *colon;
        uint16_t actual = 0;
        snprintf(spec, sizeof spec, "%s", listen_spec);
        eq = strchr(spec, '=');
        colon = eq ? strrchr(spec, ':') : NULL;
        if (!eq || !colon) {
            fprintf(stderr, "bad listen spec (host:port=service)\n");
            return 2;
        }
        *colon = 0;
        *eq = 0;
        if (vlink_forward_listen(node, s, spec, (uint16_t)atoi(colon + 1), eq + 1, &actual) !=
            NULL) {
            fprintf(stderr, "listen failed\n");
            return 1;
        }
        printf("LISTEN %s:%u -> %s\n", spec, actual, eq + 1);
        fflush(stdout);
        {
            uint64_t last = now_ms();
            char js[256];
            for (;;) {
                (void)vlink_poll(node, 1);
                if (now_ms() - last >= 1000) {
                    if (vlink_session_shadow_json(s, js, sizeof js) > 0) {
                        printf("STAT %s\n", js);
                        fflush(stdout);
                    }
                    last = now_ms();
                }
            }
        }
    }

    if (bench > 0) {
        static uint8_t buf[65536];
        size_t sent = 0;
        uint64_t start = now_ms();
        bench_timer timer = {start, start, vlink_session_file_acked(s), bench_timeout};
        int prepared = 0;
        if (vlink_session_file_begin(s) != NULL) {
            fprintf(stderr, "file begin failed\n");
            return 1;
        }
        {
            uint64_t stat_at = now_ms();
            while (sent < bench) {
                if (bench_expired(&timer, s, "send")) return 1;
                size_t n = bench - sent < sizeof buf ? bench - sent : sizeof buf;
                if (!prepared) {
                    for (size_t j = 0; j < n; j++) buf[j] = bench_byte(sent + j);
                    prepared = 1;
                }
                const char *e = vlink_session_file_write(s, buf, n);
                if (e == NULL) {
                    prepared = 0;
                    sent += n;
                    if (sent % (1024 * 1024) == 0) { printf("SENT %zu\n", sent); fflush(stdout); }
                } else if (strcmp(e, "busy") != 0) {
                    fprintf(stderr, "write failed: %s\n", e);
                    return 1;
                }
                (void)vlink_poll(node, 1);
                if (kill_carrier_after && !carrier_killed &&
                    now_ms() - start >= kill_carrier_after) {
                    carrier_killed = 1;
                    vlink_session_drop_tcp(s);
                    printf("KILL carrier\n");
                    fflush(stdout);
                }
                if (now_ms() - stat_at >= 2000) {
                    char js[512];
                    if (vlink_session_shadow_json(s, js, sizeof js) > 0) {
                        printf("STAT t=%llu sent=%zu %s\n",
                               (unsigned long long)(now_ms() - start), sent, js);
                        fflush(stdout);
                    }
                    stat_at = now_ms();
                }
            }
        }
        if (vlink_session_file_end(s) != NULL) {
            fprintf(stderr, "file end failed\n");
            return 1;
        }
        printf("SENT-ALL %zu, waiting ack\n", sent);
        fflush(stdout);
        {
            uint64_t t1 = now_ms();
            uint64_t stat_at = t1;
            int acked = 0;
            while (!acked) {
                if (bench_expired(&timer, s, "confirm")) return 1;
                uint8_t type = 0;
                static uint8_t msg[VLINK_MESSAGE_MAX];
                size_t n;
                char js[512];
                (void)vlink_poll(node, 5);
                if (now_ms() - stat_at >= 2000) {
                    if (vlink_session_shadow_json(s, js, sizeof js) > 0) {
                        printf("STAT %s\n", js);
                        fflush(stdout);
                    }
                    stat_at = now_ms();
                }
                while (vlink_session_recv_message_ex(s, &type, msg, sizeof msg, &n) == VLINK_OK) {
                    if (type == VLINK_MSG_TEXT && n >= 5 && memcmp(msg, "BENCH", 5) == 0) {
                        char want[64];
                        int len = snprintf(want, sizeof want, "BENCHOK2 %zu", bench);
                        if (n != (size_t)len || memcmp(msg, want, n) != 0) {
                            fprintf(stderr, "bench verification failed: expected %s, got %.*s\n",
                                    want, (int)n, (const char *)msg);
                            return 1;
                        }
                        acked = 1;
                        break;
                    }
                }
            }
        }
        {
            uint64_t end = now_ms();
            double secs = (double)(end - start) / 1000.0;
            printf("BENCH %llu bytes in %.3f s = %.2f MiB/s\n", (unsigned long long)bench, secs,
                   secs > 0 ? ((double)bench / (1024.0 * 1024.0)) / secs : 0.0);
        }
    }

    {
        int r;
        for (r = 0; r < echo_rounds; r++) {
            uint8_t type = 0;
            static uint8_t reply[VLINK_MESSAGE_MAX];
            size_t n = 0;
            uint64_t ts = now_ms();
            char msg[64];
            snprintf(msg, sizeof msg, "ping-%d", r);
            (void)vlink_session_send_message(s, VLINK_MSG_TEXT, msg, strlen(msg));
            while (now_ms() - ts < 3000) {
                (void)vlink_poll(node, 5);
                if (vlink_session_recv_message_ex(s, &type, reply, sizeof reply, &n) == VLINK_OK &&
                    type == VLINK_MSG_TEXT && n == strlen(msg) && !memcmp(msg, reply, n)) break;
                n = 0;
            }
            printf("ECHO %d rtt=%llu ms%s\n", r, (unsigned long long)(now_ms() - ts),
                   n > 0 ? "" : " (timeout)");
            fflush(stdout);
        }
    }

    vlink_node_close(node);
    return 0;
}

static int rv(int argc, char **argv) {
    vlink_rv_server *srv;
    uint16_t port = 24810;
    int i;
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = (uint16_t)atoi(argv[++i]);
    }
    srv = vlink_rv_server_open(port);
    if (!srv) {
        perror("rv open");
        return 1;
    }
    printf("RV UDP %u\n", vlink_rv_server_port(srv));
    fflush(stdout);
    for (;;) {
        if (vlink_rv_server_poll(srv) == 0) usleep(1000);
    }
}

static int stun_cmd(int argc, char **argv) {
    const char *server = NULL;
    int timeout = 1000;
    struct sockaddr_in to;
    int fd;
    uint8_t txid[12];
    uint8_t req[64];
    uint8_t resp[512];
    size_t n;
    fd_set rfds;
    struct timeval tv;
    struct sockaddr_in mapped;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) server = argv[++i];
        else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) timeout = atoi(argv[++i]);
    }
    if (!server) {
        fprintf(stderr, "stun needs --server host:port\n");
        return 2;
    }
    {
        char host[64];
        int port;
        const char *colon = strrchr(server, ':');
        if (!colon) {
            fprintf(stderr, "bad server\n");
            return 2;
        }
        snprintf(host, sizeof host, "%.*s", (int)(colon - server), server);
        port = atoi(colon + 1);
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, host, &to.sin_addr) != 1) {
            fprintf(stderr, "bad server address\n");
            return 2;
        }
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    for (i = 0; i < 12; i++) txid[i] = (uint8_t)(now_ms() >> (i % 8));
    n = vlink_stun_build_request(req, sizeof req, txid);
    if (sendto(fd, req, n, 0, (struct sockaddr *)&to, sizeof to) != (ssize_t)n) {
        perror("sendto");
        return 1;
    }
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    tv.tv_sec = timeout / 1000;
    tv.tv_usec = (timeout % 1000) * 1000;
    if (select(fd + 1, &rfds, NULL, NULL, &tv) <= 0) {
        fprintf(stderr, "stun timeout\n");
        return 1;
    }
    n = recvfrom(fd, resp, sizeof resp, 0, NULL, NULL);
    if (vlink_stun_parse_response(resp, n, txid, &mapped) != 0) {
        fprintf(stderr, "bad stun response\n");
        return 1;
    }
    printf("MAPPED %s:%u\n", inet_ntoa(mapped.sin_addr), ntohs(mapped.sin_port));
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr,
                "usage: %s serve|join|rv|stun ...\n"
                "  serve  [--port N] [--tcp-port N] [--pair-every S] [--identity DIR] [--name NAME]\n"
                "         [--service n=h:p]...   (--pair-every: re-mint the one-time pairing text)\n"
                "  join   <pairtext|-> [--host H] [--tcp|--auto [--auto-timeout MS]] [--tcp-port N]\n"
                "         [--bench BYTES] [--bench-timeout MS] [--listen h:p=svc] [--echo N]\n"
                "  rv     --port N\n"
                "  stun   --server host:port [--timeout MS]\n",
                argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "serve") == 0) return serve(argc, argv);
    if (strcmp(argv[1], "join") == 0) return join(argc, argv);
    if (strcmp(argv[1], "rv") == 0) return rv(argc, argv);
    if (strcmp(argv[1], "stun") == 0) return stun_cmd(argc, argv);
    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 2;
}
