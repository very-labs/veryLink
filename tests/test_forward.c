#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "test.h"
#include "vlink/vlink.h"
#include "vlink/link.h"

void test_forward(void);
static void test_half_close(void);

typedef struct pair {
    vlink_node *a;
    vlink_node *b;
    vlink_session *sa;
    vlink_session *sb;
    char dir_a[32];
    char dir_b[32];
} pair;

static void on_accept(void *ctx, vlink_session *session) {
    *(vlink_session **)ctx = session;
}

static int pump(vlink_node *a, vlink_node *b, int rounds) {
    int i;
    for (i = 0; i < rounds; i++) {
        if (vlink_poll(a, 1) != 0) return -1;
        if (vlink_poll(b, 1) != 0) return -1;
    }
    return 0;
}

static void cleanup_dir(const char *dir) {
    char path[640];
    snprintf(path, sizeof path, "%s/identity", dir);
    unlink(path);
    snprintf(path, sizeof path, "%s/peers", dir);
    unlink(path);
    rmdir(dir);
}

static uint64_t forward_clock(void *ctx) { return *(uint64_t *)ctx; }

static int open_pair_clock(pair *p, uint64_t *now) {
    vlink_config cfg;
    char err[64];
    char *text;
    int i;

    memset(p, 0, sizeof *p);
    snprintf(p->dir_a, sizeof p->dir_a, "/tmp/vlink-fa-XXXXXX");
    snprintf(p->dir_b, sizeof p->dir_b, "/tmp/vlink-fb-XXXXXX");
    if (!mkdtemp(p->dir_a) || !mkdtemp(p->dir_b)) return 0;
    memset(&cfg, 0, sizeof cfg);
    if (now) {
        cfg.now_ms = forward_clock;
        cfg.now_ctx = now;
    }
    cfg.bind_addr = "127.0.0.1";
    cfg.identity_home = p->dir_a;
    cfg.identity_name = "srv";
    p->a = vlink_node_open(&cfg, err, sizeof err);
    cfg.identity_home = p->dir_b;
    cfg.identity_name = "cli";
    p->b = vlink_node_open(&cfg, err, sizeof err);
    if (!p->a || !p->b) return 0;
    vlink_node_set_accept(p->a, on_accept, &p->sa);
    text = vlink_pairing_text(p->a, 600);
    if (!text) return 0;
    if (vlink_pair_with_text(p->b, text, NULL, NULL, &p->sb) != NULL) {
        vlink_free(text);
        return 0;
    }
    vlink_free(text);
    for (i = 0; i < 3000; i++) {
        if (pump(p->a, p->b, 1) != 0) return 0;
        if (p->sa && p->sb && vlink_session_get_state(p->sa) == VLINK_OPEN &&
            vlink_session_get_state(p->sb) == VLINK_OPEN)
            return 1;
    }
    return 0;
}

static int open_pair(pair *p) { return open_pair_clock(p, NULL); }

static void close_pair(pair *p) {
    vlink_node_close(p->b);
    vlink_node_close(p->a);
    cleanup_dir(p->dir_a);
    cleanup_dir(p->dir_b);
}

static int loopback(int family, uint16_t *port, int server) {
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(*port)};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback, .sin6_port = htons(*port)};
    struct sockaddr *addr = family == AF_INET ? (struct sockaddr *)&v4 : (struct sockaddr *)&v6;
    int fd = socket(family, SOCK_STREAM, 0);
    int one = 1;
    socklen_t len = family == AF_INET ? sizeof v4 : sizeof v6;

    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (server ? (bind(fd, addr, len) || getsockname(fd, addr, &len) || listen(fd, 4))
               : connect(fd, addr, len)) {
        close(fd);
        return -1;
    }
    if (server) *port = ntohs(family == AF_INET ? v4.sin_port : v6.sin6_port);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    return fd;
}

static int make_echo_server(uint16_t *port) { return loopback(AF_INET, port, 1); }

/* T4-4 style: a local TCP client reaches a TCP service on the peer through
 * a virtual stream -- no direct network path between the two. */
static void test_tcp_forward(const char *host, int client_family, int target_family) {
    pair p;
    int echo_fd;
    uint16_t echo_port = 0;
    int echo_conn = -1;
    uint16_t listen_port = 0;
    int cli_fd;
    int i;
    size_t got = 0;
    char out[16];
    const char *msg = "hello-forward";

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;

    echo_fd = loopback(target_family, &echo_port, 1);
    CHECK(echo_fd >= 0);
    if (echo_fd < 0) return;

    CHECK(vlink_forward_add(p.a, "dsh", target_family == AF_INET ? "127.0.0.1" : "::1", echo_port) == NULL);
    CHECK(vlink_forward_allow(p.a, "dsh", vlink_node_public_key(p.b)) == NULL);
    if (target_family == AF_INET6) CHECK(!vlink_forward_add(p.a, "dsh", "0:0:0:0:0:0:0:1", echo_port));
    CHECK(vlink_forward_add(p.a, "dsh", "::", echo_port));
    CHECK(vlink_forward_add(p.a, "dsh", "::ffff:127.0.0.1", echo_port));
    CHECK(vlink_forward_add(p.a, "dsh", "fe80::1", echo_port));
    CHECK(vlink_forward_listen(p.b, p.sa, host, 0, "dsh", &listen_port));
    CHECK(vlink_forward_listen(p.b, NULL, host, 0, "dsh", &listen_port));
    CHECK(vlink_forward_listen(p.b, p.sb, "::1%1", 0, "dsh", &listen_port));
    CHECK(!listen_port);
    CHECK(vlink_forward_listen(p.b, p.sb, host, 0, "dsh", &listen_port) == NULL);
    CHECK(listen_port != 0);

    cli_fd = loopback(client_family, &listen_port, 0);
    CHECK(cli_fd >= 0);
    CHECK(write(cli_fd, msg, strlen(msg)) == (ssize_t)strlen(msg));

    for (i = 0; i < 4000 && got < strlen(msg); i++) {
        /* Service the echo server the test stands in for. */
        if (echo_conn < 0) {
            echo_conn = accept(echo_fd, NULL, NULL);
            if (echo_conn >= 0) fcntl(echo_conn, F_SETFL, O_NONBLOCK);
        }
        if (echo_conn >= 0) {
            char buf[64];
            ssize_t n = read(echo_conn, buf, sizeof buf);
            if (n > 0) CHECK(write(echo_conn, buf, (size_t)n) == n);
        }
        CHECK(pump(p.a, p.b, 1) == 0);
        {
            ssize_t n = read(cli_fd, out + got, sizeof out - got);
            if (n > 0) got += (size_t)n;
        }
    }
    CHECK_EQ_U64(got, strlen(msg));
    CHECK(memcmp(out, msg, strlen(msg)) == 0);
    CHECK(echo_conn >= 0);

    if (client_family == AF_INET && target_family == AF_INET6 && !strcmp(host, "::")) {
        uint8_t payload[131079], copy[sizeof payload];
        size_t sent = 0, received = 0;
        for (size_t j = 0; j < sizeof payload; j++) payload[j] = (uint8_t)(j * 31 + (j >> 8));
        for (i = 0; i < 3000 && received < sizeof copy; i++) {
            if (sent < sizeof payload) {
                ssize_t n = write(cli_fd, payload + sent, sizeof payload - sent);
                if (n > 0) sent += (size_t)n;
            }
            CHECK(!pump(p.a, p.b, 1));
            ssize_t n = read(echo_conn, copy + received, sizeof copy - received);
            if (n > 0) received += (size_t)n;
        }
        CHECK(received == sizeof payload && !memcmp(copy, payload, sizeof payload));
    }

    /* Closing the client must propagate EOF to the local TCP target. */
    close(cli_fd);
    {
        int eof_seen = 0;
        for (i = 0; i < 2000 && !eof_seen; i++) {
            char b2[32];
            CHECK(pump(p.a, p.b, 1) == 0);
            if (echo_conn >= 0) {
                ssize_t n = read(echo_conn, b2, sizeof b2);
                if (n == 0) eof_seen = 1;
            }
        }
        CHECK_EQ_U64(eof_seen, 1);
    }
    if (echo_conn >= 0) close(echo_conn);
    echo_conn = -1;
    for (i = 0; i < 200 && (vlink_node_debug_fwd_conns(p.a) || vlink_node_debug_fwd_conns(p.b)); i++)
        CHECK(!pump(p.a, p.b, 1));

    /* Both bridges must have been released (M4 review P0: the bridge used to
     * live forever and block every later connection). */
    CHECK(vlink_node_debug_fwd_conns(p.a) == 0);
    /* The listener side may still hold the half-closed bridge until the peer
     * FIN is processed; it must not accumulate. */
    CHECK(vlink_node_debug_fwd_conns(p.b) <= 1);

    if (echo_conn >= 0) close(echo_conn);
    close(echo_fd);
    close_pair(&p);
}

static void denied(pair *p, const char *name, int listener) {
    vlink_stream *st = NULL;
    CHECK(!vlink_stream_open(p->sb, name, &st));
    if (!st) return;
    for (int i = 0; i < 100 && !vlink_stream_eof(st); i++) {
        CHECK(!pump(p->a, p->b, 1));
        CHECK(!vlink_stream_ready(st));
    }
    CHECK(vlink_stream_eof(st) && !vlink_stream_ready(st));
    CHECK(!vlink_stream_close(st));
    if (listener < 0) return;
    int fd = accept(listener, NULL, NULL);
    CHECK(fd < 0);
    if (fd >= 0) close(fd);
}

static int admitted(pair *p, const char *name, int listener, vlink_stream **st) {
    CHECK(!vlink_stream_open(p->sb, name, st));
    int fd = -1;
    for (int i = 0; i < 100 && (fd < 0 || !vlink_stream_ready(*st)); i++) {
        CHECK(!pump(p->a, p->b, 1));
        if (fd < 0) fd = accept(listener, NULL, NULL);
    }
    CHECK(fd >= 0 && vlink_stream_ready(*st));
    if (fd >= 0) CHECK(!fcntl(fd, F_SETFL, O_NONBLOCK));
    return fd;
}

static void disconnected(pair *p, int fd, vlink_stream *st) {
    char buf[8];
    int eof = 0;
    for (int i = 0; i < 100 && !(eof && vlink_stream_eof(st)); i++) {
        CHECK(!pump(p->a, p->b, 1));
        if (read(fd, buf, sizeof buf) == 0) eof = 1;
    }
    CHECK(eof && vlink_stream_eof(st));
    CHECK(!vlink_stream_close(st));
    close(fd);
}

static void test_admission(void) {
    vlink_config cfg = {.insecure_no_aead = 1, .bind_addr = "127.0.0.1"};
    char why[64];
    vlink_node *plain = vlink_node_open(&cfg, why, sizeof why);
    CHECK(plain && !vlink_forward_add(plain, "a", "127.0.0.1", 1));
    CHECK(vlink_forward_allow(plain, "a", NULL));
    vlink_node_close(plain);
    pair p;
    CHECK(open_pair(&p));
    if (!p.sa || !p.sb) return;
    uint16_t first = 0, second = 0;
    int a = make_echo_server(&first), b = make_echo_server(&second);
    CHECK(a >= 0 && b >= 0);
    const char *id = vlink_node_public_key(p.b);
    CHECK(vlink_forward_revoke(p.a, "") == VLINK_E_INVALID_ARGUMENT);
    CHECK(vlink_forward_revoke(p.a, "missing") == VLINK_E_NOT_FOUND);
    CHECK(vlink_forward_add(p.a, "a", "127.0.0.1", 0));
    CHECK(!vlink_forward_add(p.a, "a", "127.0.0.1", first));
    CHECK(!vlink_forward_add(p.a, "b", "127.0.0.1", second));
    for (int i = 0; i < 12; i++) denied(&p, "a", a); /* exceed stream slot count */
    /* An idle local client must learn rejection without first writing. */
    uint16_t port = 0;
    CHECK(!vlink_forward_listen(p.b, p.sb, "127.0.0.1", 0, "a", &port));
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(client >= 0 && !connect(client, (struct sockaddr *)&addr, sizeof addr));
    CHECK(!fcntl(client, F_SETFL, O_NONBLOCK));
    int eof = 0;
    for (int i = 0; i < 100 && !eof; i++) {
        CHECK(!pump(p.a, p.b, 1));
        eof = read(client, why, sizeof why) == 0;
    }
    CHECK(eof && !vlink_node_debug_fwd_conns(p.b));
    close(client);
    CHECK(!vlink_forward_allow(p.a, "a", id));
    CHECK(!vlink_forward_allow(p.a, "b", NULL));
    char invalid[65];
    memcpy(invalid, id, sizeof invalid);
    invalid[0] = id[0] == '0' ? '1' : '0';
    invalid[63] = 'z';
    CHECK(vlink_forward_allow(p.a, "a", invalid));
    CHECK(vlink_forward_add(p.a, "a", "invalid", second));
    vlink_stream *x = NULL, *y = NULL;
    int fx = admitted(&p, "a", a, &x), fy = admitted(&p, "b", b, &y);
    CHECK(!vlink_forward_add(p.a, "a", "127.0.0.1", first));
    CHECK(vlink_node_debug_fwd_conns(p.a) == 2);
    CHECK(!vlink_forward_revoke(p.a, "a") && !vlink_forward_revoke(p.a, "a"));
    CHECK(vlink_node_debug_fwd_conns(p.a) == 1);
    disconnected(&p, fx, x);
    denied(&p, "a", a);
    CHECK(!vlink_stream_write(y, "ok", 2));
    char data[2] = {0};
    size_t used = 0;
    for (int i = 0; i < 100 && used < 2; i++) {
        CHECK(!pump(p.a, p.b, 1));
        ssize_t n = read(fy, data + used, 2 - used);
        if (n > 0) used += (size_t)n;
    }
    CHECK(used == 2 && !memcmp(data, "ok", 2));
    CHECK(!vlink_forward_allow(p.a, "a", NULL));
    fx = admitted(&p, "a", a, &x);
    CHECK(!vlink_forward_allow(p.a, "a", vlink_node_public_key(p.a)));
    disconnected(&p, fx, x);
    denied(&p, "a", a);
    CHECK(!vlink_forward_allow(p.a, "a", id));
    fx = admitted(&p, "a", a, &x);
    CHECK(!vlink_forward_add(p.a, "a", "127.0.0.1", second));
    disconnected(&p, fx, x);
    denied(&p, "a", b);
    CHECK(!vlink_node_forget_peer(p.a, id));
    CHECK(!vlink_node_debug_fwd_conns(p.a));
    disconnected(&p, fy, y);
    denied(&p, "b", b);
    CHECK(vlink_session_get_state(p.sa) == VLINK_OPEN && vlink_session_get_state(p.sb) == VLINK_OPEN);
    close(a);
    close(b);
    close_pair(&p);
}

static void test_refused(void) {
    pair p;
    CHECK(open_pair(&p));
    if (!p.sa || !p.sb) return;
    uint16_t port = 0;
    int fd = loopback(AF_INET6, &port, 1);
    CHECK(fd >= 0 && port);
    close(fd);
    CHECK(!vlink_forward_add(p.a, "late", "::1", port));
    CHECK(!vlink_forward_allow(p.a, "late", NULL));
    for (int i = 0; i < 12; i++) denied(&p, "late", -1);
    CHECK(!vlink_node_debug_fwd_conns(p.a));
    fd = loopback(AF_INET6, &port, 1);
    CHECK(fd >= 0);
    vlink_stream *st = NULL;
    int target = admitted(&p, "late", fd, &st);
    CHECK(!vlink_forward_add(p.a, "late", "127.0.0.1", port));
    disconnected(&p, target, st);
    CHECK(!vlink_forward_add(p.a, "late", "::1", port));
    denied(&p, "late", fd);
    close(fd);
    int count = vlink_node_watches(p.b, NULL, 0);
    CHECK(!vlink_forward_listen(p.b, p.sb, "::1", 0, "late", &port));
    CHECK(vlink_node_watches(p.b, NULL, 0) == count + 1);
    CHECK(!vlink_session_retain(p.sb));
    vlink_session_close(p.sb);
    CHECK(!pump(p.a, p.b, 2));
    CHECK(vlink_node_watches(p.b, NULL, 0) == count);
    CHECK(vlink_forward_listen(p.b, p.sb, "::1", 0, "late", &port) && !port);
    CHECK(!vlink_session_release(p.sb));
    close_pair(&p);
}

static int client_closed(int fd) {
    struct pollfd event = {fd, POLLIN, 0};
    if (poll(&event, 1, 250) <= 0) return 0;
    char byte;
    ssize_t n = read(fd, &byte, 1);
    return !n || (n < 0 && errno == ECONNRESET);
}

static void test_link_listener(void) {
    pair p;
    uint64_t now = 1000;
    CHECK(open_pair_clock(&p, &now));
    if (!p.sa || !p.sb) return;
    vlink_session_close(p.sa);
    vlink_session_close(p.sb);
    p.sa = p.sb = NULL;
    CHECK(!pump(p.a, p.b, 2));
    const char *id = vlink_node_public_key(p.a);
    int base = vlink_node_watches(p.b, NULL, 0);
    vlink_policy_input policy = {.npaths = 1, .pin = -1, .prefer = {-1}, .current_primary = -1};
    policy.paths[0].used = 1;
    policy.paths[0].kind = VLINK_PATH_LAN;
    vlink_endpoint ep = {.family = VLINK_IPV4, .address = {127, 0, 0, 1}, .port = vlink_node_udp_port(p.a)};
    vlink_link *link = NULL;
    vlink_link_status status = {0};
    uint16_t port = 0, target = 0;
    int listener = make_echo_server(&target);
    CHECK(listener >= 0);
    CHECK(!vlink_forward_add(p.a, "stable", "127.0.0.1", target));
    CHECK(!vlink_forward_allow(p.a, "stable", vlink_node_public_key(p.b)));
    CHECK(!vlink_link_open(p.b, id, &policy, &ep, 500, &link));
    CHECK(!vlink_forward_listen_link(link, "::1", 0, "stable", &port) && port);
    CHECK(!vlink_forward_listen_link(link, "127.0.0.1", 0, "stable", NULL));
    CHECK(vlink_node_watches(p.b, NULL, 0) == base + 2);
    vlink_link_close(link);
    CHECK(vlink_node_watches(p.b, NULL, 0) == base);
    link = NULL;
    CHECK(!vlink_link_open(p.b, id, &policy, &ep, 500, &link));
    CHECK(!vlink_forward_listen_link(link, "::1", 0, "stable", &port) && port);
    now += 501;
    CHECK(!pump(p.a, p.b, 1));
    CHECK(!vlink_link_get(link, &status) && status.state == VLINK_LINK_STOPPED);
    CHECK(vlink_node_watches(p.b, NULL, 0) == base);
    CHECK(vlink_forward_listen_link(link, "::1", 0, "stable", &port) == VLINK_E_CLOSED && !port);
    vlink_link_close(link);
    link = NULL;
    CHECK(!vlink_link_open(p.b, id, &policy, &ep, 5000, &link));
    CHECK(vlink_forward_listen_link(link, "bad", 0, "stable", &port) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_forward_listen_link(link, "::1", 0, "stable", &port) && port);
    for (unsigned generation = 1; generation <= 24; generation++) {
        now += 110;
        /* This client must not be saved for the next authenticated session. */
        int early = loopback(AF_INET6, &port, 0);
        CHECK(early >= 0);
        /* connect() may return before the listener is readable. Keep the
         * remote node paused until local accept has actually run. */
        struct pollfd event = {early, POLLIN, 0};
        for (int t = 0; t < 100 && !event.revents; t++) {
            CHECK(!vlink_poll(p.b, 0));
            CHECK(poll(&event, 1, 2) >= 0);
        }
        char byte = 0;
        CHECK(client_closed(early));
        close(early);
        for (int t = 0; t < 300; t++, now += 5) {
            CHECK(!pump(p.a, p.b, 1));
            CHECK(!vlink_link_get(link, &status));
            if (status.state == VLINK_LINK_ONLINE && p.sa) break;
        }
        CHECK(status.state == VLINK_LINK_ONLINE && status.generation == generation && p.sa);
        if (!status.session || !p.sa) break;
        CHECK(vlink_node_watches(p.b, NULL, 0) == base + 1);
        int client = loopback(AF_INET6, &port, 0);
        char marker = (char)generation;
        CHECK(client >= 0 && write(client, &marker, 1) == 1);
        int remote = -1;
        for (int t = 0; t < 200 && byte != marker; t++, now++) {
            CHECK(!pump(p.a, p.b, 1));
            if (remote < 0) {
                remote = accept(listener, NULL, NULL);
                if (remote >= 0) CHECK(!fcntl(remote, F_SETFL, O_NONBLOCK));
            }
            if (remote >= 0 && read(remote, &byte, 1) == 1) break;
        }
        CHECK(remote >= 0 && byte == marker);
        CHECK(vlink_node_debug_fwd_conns(p.b) == 1);
        if (generation == 24) {
            CHECK(!vlink_node_forget_peer(p.b, id));
            CHECK(vlink_node_watches(p.b, NULL, 0) == base && !vlink_node_debug_fwd_conns(p.b));
            CHECK(vlink_session_get_state(status.session) == VLINK_OPEN);
            CHECK(vlink_forward_listen_link(link, "::1", 0, "stable", &port) == VLINK_E_NOT_PAIRED);
        } else {
            CHECK(write(client, "old", 3) == 3);
            vlink_session_close(status.session);
            vlink_session_close(p.sa);
            p.sa = NULL;
            CHECK(!pump(p.a, p.b, 1));
            CHECK(!vlink_link_get(link, &status) && status.state == VLINK_LINK_RECOVERING);
            CHECK(!vlink_node_debug_fwd_conns(p.b));
        }
        CHECK(client_closed(client));
        close(client);
        if (remote >= 0) close(remote);
    }
    vlink_link_close(link);
    close(listener);
    close_pair(&p);
}

void test_forward(void) {
    test_link_listener();
    test_admission();
    test_refused();
    test_tcp_forward("127.0.0.1", AF_INET, AF_INET);
    test_tcp_forward("127.0.0.1", AF_INET, AF_INET6);
    test_tcp_forward("::1", AF_INET6, AF_INET);
    test_tcp_forward("::1", AF_INET6, AF_INET6);
    test_tcp_forward("::", AF_INET, AF_INET6);
    test_tcp_forward("::", AF_INET6, AF_INET);
    test_half_close();
}

/* Half-close through the bridge: the echo side closes its write direction
 * first, then the client keeps sending. Those bytes must still arrive (the
 * old bridge closed the stream on the peer's FIN and truncated them). */
static void test_half_close(void) {
    pair p;
    int echo_fd;
    uint16_t echo_port = 0;
    int echo_conn = -1;
    uint16_t listen_port = 0;
    struct sockaddr_in addr;
    int cli_fd;
    int i;
    int got_greeting = 0;
    int got_data = 0;
    int got_eof = 0;
    char buf[32];

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;
    echo_fd = make_echo_server(&echo_port);
    CHECK(echo_fd >= 0);
    if (echo_fd < 0) return;
    CHECK(vlink_forward_add(p.a, "half", "127.0.0.1", echo_port) == NULL);
    CHECK(vlink_forward_allow(p.a, "half", vlink_node_public_key(p.b)) == NULL);
    CHECK(vlink_forward_listen(p.b, p.sb, "127.0.0.1", 0, "half", &listen_port) == NULL);
    CHECK(listen_port != 0);

    cli_fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(cli_fd >= 0);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0x7f000001u);
    addr.sin_port = htons(listen_port);
    CHECK(connect(cli_fd, (struct sockaddr *)&addr, sizeof addr) == 0);
    fcntl(cli_fd, F_SETFL, fcntl(cli_fd, F_GETFL, 0) | O_NONBLOCK);

    for (i = 0; i < 6000 && !(got_greeting && got_data && got_eof); i++) {
        CHECK(pump(p.a, p.b, 1) == 0);
        if (echo_conn < 0) {
            echo_conn = accept(echo_fd, NULL, NULL);
            if (echo_conn >= 0) {
                fcntl(echo_conn, F_SETFL, O_NONBLOCK);
                CHECK(write(echo_conn, "hi", 2) == 2);
                shutdown(echo_conn, SHUT_WR); /* server finished sending */
            }
        }
        if (echo_conn >= 0 && !got_greeting) {
            ssize_t n = read(cli_fd, buf, sizeof buf);
            if (n == 2 && memcmp(buf, "hi", 2) == 0) {
                got_greeting = 1;
                CHECK(write(cli_fd, "xyz", 3) == 3);
                shutdown(cli_fd, SHUT_WR); /* client keeps reading */
            }
        }
        if (got_greeting && echo_conn >= 0) {
            ssize_t n = read(echo_conn, buf, sizeof buf);
            if (n > 0) {
                if (n == 3 && memcmp(buf, "xyz", 3) == 0) got_data = 1;
            } else if (n == 0) {
                got_eof = 1;
            }
        }
    }
    CHECK_EQ_U64(got_greeting, 1);
    CHECK_EQ_U64(got_data, 1);
    CHECK_EQ_U64(got_eof, 1);

    close(cli_fd);
    if (echo_conn >= 0) close(echo_conn);
    close(echo_fd);
    close_pair(&p);
}
