#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "identity/identity.h"
#include "test.h"
#include "vlink/vlink.h"

void test_node_secure(void);
static void test_qr_pairing(void);
static void test_sas_pairing(void);

typedef struct side {
    vlink_session *session;
    int accepted;
    int client_state;
    size_t got;
} side;

static void on_accept(void *ctx, vlink_session *session) {
    side *s = (side *)ctx;
    s->session = session;
    s->accepted = 1;
}

static void on_sas(void *ctx, vlink_session *session, const char *code) {
    (void)ctx;
    CHECK_EQ_U64(strlen(code), 6);
    (void)vlink_sas_confirm(session, 1);
}

static void on_state(void *ctx, vlink_session *session, vlink_session_state state,
                     const char *reason) {
    (void)session;
    (void)reason;
    *(int *)ctx = (int)state;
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

static int open_nodes(char *dir_a, char *dir_b, vlink_node **a, vlink_node **b) {
    vlink_config cfg;
    char err[64];

    memset(&cfg, 0, sizeof cfg);
    cfg.bind_addr = "127.0.0.1";
    cfg.identity_home = dir_a;
    cfg.identity_name = "node-a";
    *a = vlink_node_open(&cfg, err, sizeof err);
    cfg.identity_home = dir_b;
    cfg.identity_name = "node-b";
    *b = vlink_node_open(&cfg, err, sizeof err);
    return (*a != NULL) && (*b != NULL);
}

/* After a QR pairing both tables hold the other key, so a plain paired-mode
 * connect (0x01) must be accepted -- and it is the mode identity is checked in. */
static void test_paired_reconnect(void) {
    char dir_a[] = "/tmp/vlink-rc-XXXXXX";
    char dir_b[] = "/tmp/vlink-rd-XXXXXX";
    vlink_node *a = NULL;
    vlink_node *b = NULL;
    side srv;
    side cli;
    vlink_session *session = NULL;
    char *text;
    unsigned port;
    int i;

    if (!mkdtemp(dir_a) || !mkdtemp(dir_b)) {
        CHECK(0);
        return;
    }
    memset(&srv, 0, sizeof srv);
    memset(&cli, 0, sizeof cli);
    CHECK(open_nodes(dir_a, dir_b, &a, &b) == 1);
    if (!a || !b) return;

    /* Pair once. */
    vlink_node_set_accept(a, on_accept, &srv);
    text = vlink_pairing_text(a, 600);
    CHECK(text != NULL);
    if (!text) return;
    CHECK(vlink_pair_with_text(b, text, on_state, &cli.client_state, &session) == NULL);
    for (i = 0; i < 3000; i++) {
        if (pump(a, b, 1) != 0) break;
        if (cli.client_state == VLINK_OPEN && srv.session &&
            vlink_session_get_state(srv.session) == VLINK_OPEN)
            break;
    }
    CHECK(cli.client_state == VLINK_OPEN);
    vlink_free(text);
    vlink_node_close(b);
    vlink_node_close(a);

    {
        uint64_t sd = 3;
        vlink_identity *ia = vlink_identity_open(dir_a, "chk", NULL, &sd, NULL, 0);
        vlink_identity *ib = vlink_identity_open(dir_b, "chk", NULL, &sd, NULL, 0);
        CHECK_EQ_U64(ia ? vlink_identity_peer_count(ia) : 0, 1);
        CHECK_EQ_U64(ib ? vlink_identity_peer_count(ib) : 0, 1);
        vlink_identity_close(ia);
        vlink_identity_close(ib);
    }
    /* Reopen from the same directories: the paired tables must be enough for
     * mode 0x01, with no shared psk configured. */
    a = b = NULL;
    memset(&srv, 0, sizeof srv);
    memset(&cli, 0, sizeof cli);
    CHECK(open_nodes(dir_a, dir_b, &a, &b) == 1);
    if (!a || !b) return;
    vlink_node_set_accept(a, on_accept, &srv);
    port = (unsigned)atoi(vlink_local_port(a));
    CHECK(vlink_connect(b, "127.0.0.1", (uint16_t)port, on_state, &cli.client_state, &session) ==
          NULL);
    for (i = 0; i < 3000 && (cli.client_state != VLINK_OPEN || !srv.accepted); i++) {
        if (pump(a, b, 1) != 0) break;
        if (cli.client_state == VLINK_CLOSED) break;
    }
    CHECK(cli.client_state == VLINK_OPEN);
    CHECK(srv.accepted);

    {
        uint8_t data[4096];
        uint8_t out[4096];
        size_t got = 0;
        memset(data, 0x6d, sizeof data);
        CHECK(vlink_session_send(session, data, sizeof data) == NULL);
        for (i = 0; i < 3000 && got < sizeof data; i++) {
            size_t n;
            if (pump(a, b, 1) != 0) break;
            n = vlink_session_recv(srv.session, out + got, sizeof data - got);
            got += n;
        }
        CHECK_EQ_U64(got, sizeof data);
        CHECK(memcmp(data, out, sizeof data) == 0);
    }

    vlink_node_close(b);
    vlink_node_close(a);
    cleanup_dir(dir_a);
    cleanup_dir(dir_b);
}

/* Two devices with no pairing record must not connect in paired mode. */
static void test_unpaired_refused(void) {
    char dir_a[] = "/tmp/vlink-ua-XXXXXX";
    char dir_b[] = "/tmp/vlink-ub-XXXXXX";
    vlink_node *a = NULL;
    vlink_node *b = NULL;
    side srv;
    side cli;
    vlink_session *session = NULL;
    unsigned port;
    int i;

    if (!mkdtemp(dir_a) || !mkdtemp(dir_b)) {
        CHECK(0);
        return;
    }
    memset(&srv, 0, sizeof srv);
    memset(&cli, 0, sizeof cli);
    CHECK(open_nodes(dir_a, dir_b, &a, &b) == 1);
    if (!a || !b) return;
    vlink_node_set_accept(a, on_accept, &srv);
    port = (unsigned)atoi(vlink_local_port(a));
    CHECK(vlink_connect(b, "127.0.0.1", (uint16_t)port, on_state, &cli.client_state, &session) ==
          NULL);

    /* The dialler completes its own half then waits for the peer; the 10 s
     * handshake deadline turns that into a CLOSED, never OPEN. */
    for (i = 0; i < 13000 && cli.client_state != VLINK_CLOSED; i++) {
        if (pump(a, b, 1) != 0) break;
    }
    CHECK(cli.client_state != VLINK_OPEN);
    CHECK(cli.client_state == VLINK_CLOSED);

    vlink_node_close(b);
    vlink_node_close(a);
    cleanup_dir(dir_a);
    cleanup_dir(dir_b);
}

static void test_qr_pairing(void) {
    char dir_a[] = "/tmp/vlink-pa-XXXXXX";
    char dir_b[] = "/tmp/vlink-pb-XXXXXX";
    vlink_node *shower = NULL;
    vlink_node *joiner = NULL;
    side srv;
    side cli;
    vlink_session *session = NULL;
    char *text;
    int i;

    if (!mkdtemp(dir_a) || !mkdtemp(dir_b)) {
        CHECK(0);
        return;
    }
    memset(&srv, 0, sizeof srv);
    memset(&cli, 0, sizeof cli);
    CHECK(open_nodes(dir_a, dir_b, &shower, &joiner) == 1);
    if (!shower || !joiner) return;

    CHECK(vlink_node_public_key(shower) != NULL);
    CHECK_EQ_U64(strlen(vlink_node_public_key(shower)), 64);

    vlink_node_set_accept(shower, on_accept, &srv);
    text = vlink_pairing_text(shower, 600);
    CHECK(text != NULL);
    if (!text) return;
    CHECK(strncmp(text, "PT2-", 4) == 0);

    CHECK(vlink_pair_with_text(joiner, text, on_state, &cli.client_state, &session) == NULL);
    CHECK(session != NULL);

    for (i = 0; i < 3000; i++) {
        if (pump(joiner, shower, 1) != 0) break;
        if (cli.client_state == VLINK_OPEN && srv.session &&
            vlink_session_get_state(srv.session) == VLINK_OPEN)
            break;
        if (cli.client_state == VLINK_CLOSED) break;
    }
    CHECK(cli.client_state == VLINK_OPEN);
    CHECK(srv.accepted);
    CHECK(vlink_session_get_state(srv.session) == VLINK_OPEN);
    CHECK(vlink_session_paired(session) == 1);

    {
        uint64_t seed = 7;
        vlink_identity *ia = vlink_identity_open(dir_a, "check", NULL, &seed, NULL, 0);
        vlink_identity *ib = vlink_identity_open(dir_b, "check", NULL, &seed, NULL, 0);
        CHECK(ia != NULL);
        CHECK(ib != NULL);
        if (ia && ib) {
            CHECK_EQ_U64(vlink_identity_peer_count(ia), 1);
            CHECK_EQ_U64(vlink_identity_peer_count(ib), 1);
        }
        vlink_identity_close(ia);
        vlink_identity_close(ib);
    }

    {
        uint8_t data[1024];
        uint8_t out[1024];
        size_t got = 0;
        memset(data, 0x3c, sizeof data);
        CHECK(vlink_session_send(session, data, sizeof data) == NULL);
        for (i = 0; i < 3000 && got < sizeof data; i++) {
            size_t n;
            if (pump(joiner, shower, 1) != 0) break;
            n = vlink_session_recv(srv.session, out + got, sizeof data - got);
            got += n;
        }
        CHECK_EQ_U64(got, sizeof data);
        CHECK(memcmp(data, out, sizeof data) == 0);
    }

    vlink_free(text);
    vlink_node_close(joiner);
    vlink_node_close(shower);
    cleanup_dir(dir_a);
    cleanup_dir(dir_b);
}

static void paired_event(void *ctx, const vlink_event *ev) {
    int *seen = ctx;
    if (ev->type == VLINK_EVENT_DISCONNECTED) {
        CHECK(ev->result == VLINK_E_IDENTITY);
        *seen |= 4;
    } else if (ev->type == VLINK_EVENT_CONNECTED || ev->type == VLINK_EVENT_PAIRED) {
        CHECK(vlink_session_paired(ev->session));
        *seen |= ev->type == VLINK_EVENT_CONNECTED ? 1 : 2;
    }
}

static void test_pair_write_failure(void) {
    char da[] = "/tmp/vlink-wa-XXXXXX", db[] = "/tmp/vlink-wb-XXXXXX", path[128];
    vlink_node *a = NULL, *b = NULL;
    vlink_session *s = NULL;
    int seen = 0;
    if (!mkdtemp(da) || !mkdtemp(db)) { CHECK(0); return; }
    CHECK(open_nodes(da, db, &a, &b));
    if (a && b) {
        snprintf(path, sizeof path, "%s/peers.tmp", db);
        CHECK(!mkdir(path, 0700));
        side server = {0};
        vlink_node_set_accept(a, on_accept, &server);
        vlink_node_set_event_handler(b, paired_event, &seen);
        char *text = vlink_pairing_text(a, 60);
        CHECK(text && !vlink_pair_with_text(b, text, NULL, NULL, &s));
        vlink_free(text);
        CHECK(!pump(a, b, 40));
        CHECK(seen == 4 && s && !vlink_session_paired(s));
        CHECK(!rmdir(path));
    }
    if (b) vlink_node_close(b);
    if (a) vlink_node_close(a);
    cleanup_dir(da);
    cleanup_dir(db);
}

static void test_sas_pairing(void) {
    char dir_a[] = "/tmp/vlink-sa-XXXXXX";
    char dir_b[] = "/tmp/vlink-sb-XXXXXX";
    vlink_node *shower = NULL;
    vlink_node *joiner = NULL;
    side srv;
    side cli;
    vlink_session *session = NULL;
    unsigned port;
    int i;

    if (!mkdtemp(dir_a) || !mkdtemp(dir_b)) {
        CHECK(0);
        return;
    }
    memset(&srv, 0, sizeof srv);
    memset(&cli, 0, sizeof cli);
    CHECK(open_nodes(dir_a, dir_b, &shower, &joiner) == 1);
    if (!shower || !joiner) return;

    vlink_node_set_accept(shower, on_accept, &srv);
    vlink_node_set_sas(shower, on_sas, NULL);
    int seen = 0;
    vlink_node_set_event_handler(joiner, paired_event, &seen);
    port = (unsigned)atoi(vlink_local_port(shower));

    CHECK(vlink_pair_with_sas(joiner, "127.0.0.1", (uint16_t)port, on_state, on_sas,
                              &cli.client_state, &session) == NULL);
    CHECK(session != NULL);

    for (i = 0; i < 4000; i++) {
        if (pump(joiner, shower, 1) != 0) break;
        if (session && vlink_session_paired(session) && srv.session &&
            vlink_session_paired(srv.session))
            break;
        if (cli.client_state == VLINK_CLOSED) break;
    }
    CHECK(cli.client_state == VLINK_OPEN);
    CHECK(session != NULL && vlink_session_paired(session) == 1);
    CHECK(srv.session != NULL && vlink_session_paired(srv.session) == 1);
    CHECK(seen == 3);

    {
        uint64_t seed = 11;
        vlink_identity *ia = vlink_identity_open(dir_a, "check", NULL, &seed, NULL, 0);
        vlink_identity *ib = vlink_identity_open(dir_b, "check", NULL, &seed, NULL, 0);
        CHECK(ia && ib);
        if (ia && ib) {
            CHECK_EQ_U64(vlink_identity_peer_count(ia), 1);
            CHECK_EQ_U64(vlink_identity_peer_count(ib), 1);
        }
        vlink_identity_close(ia);
        vlink_identity_close(ib);
    }

    vlink_node_close(joiner);
    vlink_node_close(shower);
    cleanup_dir(dir_a);
    cleanup_dir(dir_b);
}

static uint64_t retry_clock(void *ctx) { return *(uint64_t *)ctx; }

typedef struct dial_log {
    vlink_session *s;
    int opens, closed;
    uint32_t path;
    vlink_result result;
} dial_log;

static void dial_event(void *ctx, const vlink_event *ev) {
    dial_log *log = ctx;
    CHECK(log->s && ev->session == log->s && !ev->incoming);
    if (ev->type == VLINK_EVENT_CONNECTED) {
        log->opens++;
        log->path = ev->path_id;
    } else if (ev->type == VLINK_EVENT_DISCONNECTED) {
        log->closed++;
        log->result = ev->result;
    }
}

enum dial_case { UDP_ONLY, TCP_ONLY, AUTO_STANDBY, AUTO_FALLBACK, EXPIRED, CANCEL, REFUSED };

static void test_dial(enum dial_case which) {
    char da[] = "/tmp/vlink-da-XXXXXX", db[] = "/tmp/vlink-db-XXXXXX", err[64];
    struct sockaddr_in addr = {0};
    socklen_t len = sizeof addr;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    uint64_t now = 5000;
    vlink_config cfg = VLINK_CONFIG_INIT;
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    dial_log log = {0};
    side server = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(fd >= 0 && !bind(fd, (struct sockaddr *)&addr, sizeof addr));
    CHECK(!getsockname(fd, (struct sockaddr *)&addr, &len));
    close(fd); /* REFUSED needs a closed port, not a bound non-listening socket. */
    CHECK(mkdtemp(da) && mkdtemp(db));
    cfg.bind_addr = "127.0.0.1";
    cfg.now_ms = retry_clock;
    cfg.now_ctx = &now;
    d.tcp_port = ntohs(addr.sin_port);
    cfg.tcp_port = which == REFUSED ? 0 : d.tcp_port;
    cfg.identity_home = da;
    vlink_node *a = vlink_node_open(&cfg, err, sizeof err);
    cfg.tcp_port = 0;
    cfg.identity_home = db;
    vlink_node *b = vlink_node_open(&cfg, err, sizeof err);
    CHECK(a && b);
    if (!a || !b) goto done;
    vlink_node_set_accept(a, on_accept, &server);
    vlink_node_set_event_handler(b, dial_event, &log);
    CHECK(vlink_dial(b, &d, &log.s) == VLINK_E_INVALID_ARGUMENT && !log.s);
    char *text = vlink_pairing_text(a, 120);
    d.pairing_text = text;
    d.timeout_ms = 1000;
    d.udp_timeout_ms = 100;
    if (which == UDP_ONLY) {
        d.struct_size = offsetof(vlink_dial_options, udp_timeout_ms);
        CHECK(vlink_dial(b, &d, &log.s) == VLINK_E_INVALID_ARGUMENT && !log.s);
        d.struct_size = sizeof d;
        d.version++;
        CHECK(vlink_dial(b, &d, &log.s) == VLINK_E_UNSUPPORTED && !log.s);
        d.version--;
    }
    if (which == UDP_ONLY || which == EXPIRED) d.transport = VLINK_TRANSPORT_UDP;
    if (which == TCP_ONLY || which == CANCEL || which == REFUSED) d.transport = VLINK_TRANSPORT_TCP;
    if (which == AUTO_FALLBACK || which == EXPIRED) d.udp_port = 1;
    CHECK(vlink_dial(b, &d, &log.s) == VLINK_OK && log.s);
    vlink_free(text);
    CHECK(!log.opens && !log.closed);
    if (which == AUTO_FALLBACK) {
        vlink_stream *st = NULL;
        CHECK(vlink_result_from_reason(vlink_session_send(log.s, "early", 5)) == VLINK_E_WOULD_BLOCK);
        CHECK(vlink_result_from_reason(vlink_session_finish(log.s)) == VLINK_E_WOULD_BLOCK);
        CHECK(vlink_session_send_message_ex(log.s, VLINK_MSG_TEXT, "x", 1) == VLINK_E_WOULD_BLOCK);
        CHECK(vlink_result_from_reason(vlink_session_send_datagram(log.s, VLINK_LANE_R, 0, 10, "x", 1))
              == VLINK_E_WOULD_BLOCK);
        CHECK(vlink_result_from_reason(vlink_session_file_begin(log.s)) == VLINK_E_WOULD_BLOCK);
        CHECK(vlink_result_from_reason(vlink_stream_open(log.s, "test", &st)) == VLINK_E_WOULD_BLOCK && !st);
        CHECK(vlink_session_path_add(log.s, "127.0.0.1", 42, 2) == -1);
    }
    if (which == CANCEL || which == TCP_ONLY) {
        vlink_watch w[2];
        CHECK(vlink_node_watches(b, w, 2) == 2 && w[1].events == VLINK_IO_WRITE);
    }
    if (which == CANCEL) vlink_session_close(log.s);
    if (which == EXPIRED) now += d.timeout_ms;
    if (which == AUTO_FALLBACK) {
        now += 99;
        CHECK(vlink_next_timeout_ms(b) == 1 && !vlink_poll(b, 0));
        CHECK(!log.closed && !log.opens && vlink_node_watches(b, NULL, 0) == 1);
        now++;
    }
    CHECK(!pump(a, b, 30));
    if (which >= EXPIRED) {
        if (log.closed != 1) fprintf(stderr, "dial case %d: open=%d closed=%d state=%d watches=%d\n",
            which, log.opens, log.closed, vlink_session_get_state(log.s), vlink_node_watches(b, NULL, 0));
        CHECK(!log.opens && log.closed == 1 && vlink_node_watches(b, NULL, 0) == 1);
        CHECK(log.result == (which == CANCEL ? VLINK_E_CLOSED :
                             which == EXPIRED ? VLINK_E_TIMEOUT : VLINK_E_UNREACHABLE));
    } else {
        CHECK(log.opens == 1 && !log.closed && server.session);
        CHECK(log.path == ((which == TCP_ONLY || which == AUTO_FALLBACK) ? VLINK_PATH_TCP_ID : 0));
        CHECK(vlink_node_watches(b, NULL, 0) == (which == UDP_ONLY ? 1 : 2));
        CHECK(vlink_session_paired(log.s));
        vlink_peer copy, current;
        char id[65];
        CHECK(vlink_node_peer_count(b) == 1);
        CHECK(vlink_node_peer_at(b, 1, &copy) == VLINK_E_NOT_FOUND);
        CHECK(vlink_node_peer_at(b, 0, &copy) == VLINK_OK && !strcmp(copy.via, "qr"));
        CHECK(vlink_peer_device_id(&copy, id) == VLINK_OK && !strcmp(id, vlink_node_public_key(a)));
        CHECK(vlink_session_peer(log.s, &current) == VLINK_OK && !memcmp(copy.pub, current.pub, 32));
        CHECK(vlink_node_peer(b, "bad", &current) == VLINK_E_INVALID_ARGUMENT);
        CHECK(vlink_node_peer(b, id, &current) == VLINK_OK && current.added == copy.added);
        CHECK(!vlink_session_send(log.s, "test", 4));
        CHECK(!pump(a, b, 10));
        char buf[4];
        CHECK(vlink_session_recv(server.session, buf, sizeof buf) == 4 && !memcmp(buf, "test", 4));
        if (which == UDP_ONLY || which == TCP_ONLY) {
            vlink_session_close(log.s);
            CHECK(!pump(a, b, 10) && log.closed == 1);
            CHECK(vlink_node_watches(b, NULL, 0) == 1);
            log = (dial_log){0};
            d.pairing_text = NULL;
            d.host = cfg.bind_addr;
            d.udp_port = vlink_node_udp_port(a);
            now += 101; /* leave the same-address UDP probe suppression window */
            CHECK(vlink_dial_peer(b, id, &d, &log.s) == VLINK_OK);
            CHECK(vlink_session_peer(log.s, &current) == VLINK_E_WOULD_BLOCK);
            CHECK(!pump(a, b, 30) && log.opens == 1 && !log.closed);
            CHECK(!vlink_session_paired(log.s)); /* not a second pairing */
            CHECK(vlink_session_peer(log.s, &current) == VLINK_OK && !memcmp(copy.pub, current.pub, 32));
            CHECK(vlink_node_forget_peer(b, id) == VLINK_OK && !vlink_node_peer_count(b));
            CHECK(vlink_node_forget_peer(b, id) == VLINK_E_NOT_FOUND);
            CHECK(vlink_session_get_state(log.s) == VLINK_OPEN);
            CHECK(vlink_session_peer(log.s, &current) == VLINK_E_NOT_PAIRED);
            vlink_session *unused = log.s;
            CHECK(vlink_dial_peer(b, id, &d, &unused) == VLINK_E_NOT_PAIRED && !unused);
            CHECK(!strcmp(copy.via, "qr") && copy.name[0]);
        }
    }
done:
    if (b) vlink_node_close(b);
    if (a) vlink_node_close(a);
    cleanup_dir(da);
    cleanup_dir(db);
}

static void test_wrong_device(void) {
    char da[] = "/tmp/vlink-pa-XXXXXX", db[] = "/tmp/vlink-pb-XXXXXX";
    char dc[] = "/tmp/vlink-pc-XXXXXX", err[64];
    if (!mkdtemp(da) || !mkdtemp(db) || !mkdtemp(dc)) { CHECK(0); return; }
    uint64_t now = 5000;
    vlink_config cfg = VLINK_CONFIG_INIT;
    cfg.bind_addr = "127.0.0.1";
    cfg.now_ms = retry_clock;
    cfg.now_ctx = &now;
    cfg.identity_home = da;
    vlink_node *a = vlink_node_open(&cfg, err, sizeof err);
    cfg.identity_home = db;
    vlink_node *b = vlink_node_open(&cfg, err, sizeof err);
    cfg.identity_home = dc;
    vlink_node *c = vlink_node_open(&cfg, err, sizeof err);
    side srv[2] = {{0}, {0}};
    vlink_node *remote[] = {a, c};
    CHECK(a && b && c);
    if (!a || !b || !c) goto done;
    for (int i = 0; i < 2; i++) {
        vlink_session *s = NULL;
        vlink_node_set_accept(remote[i], on_accept, &srv[i]);
        char *text = vlink_pairing_text(remote[i], 120);
        CHECK(text && !vlink_pair_with_text(b, text, NULL, NULL, &s));
        vlink_free(text);
        CHECK(!pump(remote[i], b, 30) && vlink_session_paired(s));
        vlink_session_close(s);
        CHECK(!pump(remote[i], b, 10));
        now += 101;
    }
    CHECK(vlink_node_peer_count(b) == 2);
    dial_log log = {0};
    vlink_node_set_event_handler(b, dial_event, &log);
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = cfg.bind_addr;
    d.udp_port = vlink_node_udp_port(c);
    CHECK(vlink_dial_peer(b, vlink_node_public_key(a), &d, &log.s) == VLINK_OK);
    CHECK(!pump(c, b, 30) && !log.opens && log.closed == 1 && log.result == VLINK_E_REJECTED);
    CHECK(vlink_node_peer_count(b) == 2);
done:
    if (a) vlink_node_close(a);
    if (b) vlink_node_close(b);
    if (c) vlink_node_close(c);
    cleanup_dir(da);
    cleanup_dir(db);
    cleanup_dir(dc);
}

static void record_path(void *ctx, const vlink_event *event) {
    if (event->type == VLINK_EVENT_PATH_CHANGED) *(uint32_t *)ctx = event->path_id;
}

static void test_standby_retry(void) {
    char da[] = "/tmp/vlink-ra-XXXXXX", db[] = "/tmp/vlink-rb-XXXXXX", err[64];
    struct sockaddr_in addr = {0};
    socklen_t len = sizeof addr;
    int fd = socket(AF_INET, SOCK_STREAM, 0), state = 0;
    vlink_config cfg = {0};
    vlink_node *a, *b;
    vlink_session *s = NULL;
    side server = {0};
    uint64_t now = 1000;
    uint32_t path = 0;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    close(fd);
    CHECK(mkdtemp(da) && mkdtemp(db));
    cfg.bind_addr = "127.0.0.1";
    cfg.now_ms = retry_clock;
    cfg.now_ctx = &now;
    cfg.tcp_port = ntohs(addr.sin_port);
    cfg.identity_home = da;
    a = vlink_node_open(&cfg, err, sizeof err);
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config = cfg;
    opts.config.identity_home = db;
    vlink_node *collision = a;
    CHECK(vlink_open(&opts, &collision) == VLINK_E_IO && collision == NULL);
    cfg.tcp_port = 0;
    cfg.identity_home = db;
    b = vlink_node_open(&cfg, err, sizeof err);
    CHECK(a && b);
    if (!a || !b) goto done;
    vlink_node_set_accept(a, on_accept, &server);
    vlink_node_set_event_handler(b, record_path, &path);
    char *text = vlink_pairing_text(a, 120);
    CHECK(text && !vlink_pair_with_text(b, text, on_state, &state, &s));
    vlink_free(text);
    CHECK(!pump(a, b, 20) && state == VLINK_OPEN && server.session);
    if (!server.session || !s) goto done;
    CHECK(!vlink_session_attach_tcp(b, s, cfg.bind_addr, vlink_node_tcp_port(a)));
    vlink_watch watches[3] = {{0, 0}, {-1, 0}, {-1, 0}};
    int fds[3];
    CHECK(vlink_node_watches(a, NULL, 0) == 2);
    CHECK(vlink_node_watches(a, watches, 1) == 2 && watches[1].fd == -1);
    CHECK(vlink_node_watches(a, NULL, 1) == -1);
    CHECK(vlink_fds(a, fds, 3) == 2 && fds[0] == watches[0].fd);
    CHECK(vlink_node_udp_port(a) == atoi(vlink_local_port(a)));
    CHECK(vlink_next_timeout_ms(b) == 0); /* first carrier probe */
    for (int delay = 1000; delay <= 2000; delay *= 2) {
        CHECK(!pump(a, b, 10));
        CHECK(vlink_node_watches(a, watches, 3) == 3);
        CHECK(watches[2].events & VLINK_IO_READ);
        CHECK(vlink_node_watches(b, watches, 3) == 2);
        CHECK(!vlink_session_prefer_tcp(server.session, 1));
        vlink_session_drop_tcp(server.session); /* unexpected EOF at the dialler */
        CHECK(!pump(a, b, 10));
        now += delay - 1;
        CHECK(!pump(a, b, 5) && vlink_session_prefer_tcp(s, 1) != 0);
        CHECK(vlink_node_watches(b, NULL, 0) == 1);
        CHECK(vlink_next_timeout_ms(b) >= 0 && vlink_next_timeout_ms(b) <= 1);
        CHECK(vlink_session_get_state(s) == VLINK_OPEN);
        now++;
        CHECK(vlink_next_timeout_ms(b) == 0);
        CHECK(!pump(a, b, 10) && !vlink_session_prefer_tcp(s, 1));
    }
    uint8_t type, msg[16];
    /* Opt in to framed delivery before the receiving poll. */
    CHECK(!vlink_session_recv_message(server.session, &type, msg, sizeof msg));
    CHECK(!vlink_session_send_message(s, VLINK_MSG_TEXT, "restored", 8));
    CHECK(vlink_next_timeout_ms(b) == 0);
    CHECK(!vlink_poll(b, 0));
    CHECK(path == VLINK_PATH_TCP_ID);
    /* Drive the recipient solely from host readiness, not a periodic SDK poll. */
    CHECK(vlink_node_watches(a, watches, 3) == 3);
    struct pollfd host[3];
    for (int k = 0; k < 3; k++) {
        short events = (watches[k].events & VLINK_IO_READ) ? POLLIN : 0;
        if (watches[k].events & VLINK_IO_WRITE) events |= POLLOUT;
        host[k] = (struct pollfd){watches[k].fd, events, 0};
    }
    CHECK(poll(host, 3, 500) > 0 && (host[2].revents & POLLIN));
    CHECK(!vlink_poll(a, 0));
    CHECK(vlink_session_recv_message(server.session, &type, msg, sizeof msg) == 8 &&
          type == VLINK_MSG_TEXT && !memcmp(msg, "restored", 8));
    vlink_session_drop_tcp(server.session);
    CHECK(!pump(a, b, 10));
    vlink_session_drop_tcp(s); /* cancel even when there is no live fd */
    CHECK(path == 0);
    now += 5000;
    CHECK(!pump(a, b, 10) && vlink_session_prefer_tcp(s, 1) != 0);
    CHECK(vlink_session_get_state(s) == VLINK_OPEN);
done:
    if (b) vlink_node_close(b);
    if (a) vlink_node_close(a);
    cleanup_dir(da);
    cleanup_dir(db);
}

void test_node_secure(void) {
    test_wrong_device();
    for (int i = UDP_ONLY; i <= REFUSED; i++) test_dial((enum dial_case)i);
    test_standby_retry();
    test_pair_write_failure();
    test_qr_pairing();
    test_sas_pairing();
    test_paired_reconnect();
    test_unpaired_refused();
}
