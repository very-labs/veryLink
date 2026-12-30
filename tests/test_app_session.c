/* Real encrypted loopback and external-stream tests. No private headers. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <vlink_app_session.h>
#include <vlink/carrier.h>
#include <vlink/channel.h>
#include <vlink/race.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

typedef struct side {
    vlink_node *node;
    vlink_session *core;
    vlink_app_session *app;
    vlink_app_options opt;
    uint32_t grant;
    unsigned calls, connected, messages;
    char home[64], expected[65];
} side;

static uint64_t now_ms(void) {
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return 1000u * (uint64_t)ts.tv_sec + (uint64_t)ts.tv_nsec / 1000000u;
}

static vlink_app_status status(vlink_app_session *s) {
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_get_status(s, &st));
    return st;
}

static uint32_t allow(void *ctx, const vlink_app_peer_view *peer, const char *service, uint32_t req) {
    side *e = ctx;
    CHECK(peer->evidence == VLINK_APP_DEVICE_PIN && !peer->local_principal);
    CHECK(peer->device_id && !strcmp(peer->device_id, e->expected));
    CHECK(!strcmp(service, e->opt.service));
    ++e->calls;
    return e->grant & req;
}

static void accept_one(void *ctx, vlink_session *core) {
    side *e = ctx;
    CHECK(!e->app);
    CHECK(!vlink_app_bind_core(core, &e->opt, &e->app));
}

static void event(void *ctx, const vlink_event *ev) {
    side *e = ctx;
    if (ev->type == VLINK_EVENT_MESSAGE) ++e->messages;
    if (ev->type == VLINK_EVENT_CONNECTED) {
        e->core = ev->session;
        ++e->connected;
    }
}

static uint16_t loopback_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof addr;
    CHECK(fd >= 0 && !bind(fd, (struct sockaddr *)&addr, n));
    CHECK(!getsockname(fd, (struct sockaddr *)&addr, &n));
    close(fd);
    return ntohs(addr.sin_port);
}

static void setup(side p[2]) {
    memset(p, 0, 2 * sizeof *p);
    for (int i = 0; i < 2; ++i) {
        side *e = &p[i];
        strcpy(e->home, "/tmp/vl-app-XXXXXX");
        CHECK(mkdtemp(e->home));
        vlink_options opt = VLINK_OPTIONS_INIT;
        opt.config.identity_home = e->home;
        opt.config.bind_addr = "127.0.0.1";
        if (i) opt.config.tcp_port = loopback_port();
        CHECK(!vlink_open(&opt, &e->node));
        vlink_node_set_event_handler(e->node, event, e);
        strcpy(p[1-i].expected, vlink_node_public_key(e->node));
        e->opt = (vlink_app_options)VLINK_APP_OPTIONS_INIT;
        e->opt.service = "service/input";
        e->opt.allow = allow;
        e->opt.policy_ctx = e;
        e->opt.optional_features = VLINK_APP_LATEST;
        e->opt.max_pending_frames = 2;
        e->grant = VLINK_APP_MESSAGE | VLINK_APP_LATEST;
    }
    vlink_node_set_accept(p[1].node, accept_one, &p[1]);
}

static void teardown(side p[2]) {
    for (int i = 0; i < 2; ++i) {
        char name[96];
        vlink_node_close(p[i].node);
        if (p[i].app) {
            CHECK(status(p[i].app).state == VLINK_APP_CLOSED || status(p[i].app).state == VLINK_APP_OFFLINE);
            vlink_app_close(p[i].app);
            vlink_app_close(p[i].app);
            vlink_app_destroy(p[i].app);
        }
        snprintf(name, sizeof name, "%s/identity", p[i].home); unlink(name);
        snprintf(name, sizeof name, "%s/peers", p[i].home); unlink(name);
        CHECK(!rmdir(p[i].home));
    }
}

static void start(side p[2], vlink_transport transport) {
    vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
    char *pairing = vlink_pairing_text(p[1].node, 60);
    CHECK(pairing);
    dial.pairing_text = pairing;
    dial.transport = transport;
    dial.host = "127.0.0.1";
    if (transport == VLINK_TRANSPORT_TCP) dial.tcp_port = vlink_node_tcp_port(p[1].node);
    CHECK(!vlink_app_dial(p[0].node, NULL, &dial, &p[0].opt, &p[0].app));
    vlink_free(pairing);
    CHECK(vlink_app_send(p[0].app, 0, NULL, 0) == VLINK_E_WOULD_BLOCK);
    CHECK(!p[0].calls);
}

static vlink_result pump(side p[2]) {
    for (int i = 0; i < 2; ++i) {
        CHECK(!vlink_poll(p[i].node, 0));
        vlink_app_session *s = p[i].app;
        if (!s || status(s).state >= VLINK_APP_OFFLINE) continue;
        vlink_result r = vlink_app_step(s, now_ms(), 4);
        if (r) return r;
    }
    return VLINK_OK;
}

static void ready(side p[2]) {
    uint64_t until = now_ms() + 3000;
    while (!p[1].app || status(p[0].app).state != VLINK_APP_READY ||
           status(p[1].app).state != VLINK_APP_READY) CHECK(now_ms() < until && !pump(p));
    CHECK(p[0].calls && p[1].calls);
}

static void expect(side p[2], int dst, const void *data, size_t n) {
    vlink_app_session *s = p[dst].app;
    uint64_t gen = status(s).generation, until = now_ms() + 3000;
    size_t len = 0;
    vlink_result r;
    while ((r = vlink_app_recv(s, gen, NULL, 0, &len)) == VLINK_E_WOULD_BLOCK)
        CHECK(now_ms() < until && !pump(p));
    CHECK(len == n);
    if (!n) { CHECK(!r); return; }
    CHECK(r == VLINK_E_BUFFER_TOO_SMALL);
    uint8_t *buf = malloc(n);
    CHECK(buf && !vlink_app_recv(s, gen, buf, n, &len) && len == n && !memcmp(buf, data, n));
    free(buf);
}

static void external_path(side p[2]) {
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    for (int i = 0; i < 2; ++i) {
        CHECK(!fcntl(fd[i], F_SETFL, O_NONBLOCK));
        CHECK(!vlink_carrier_attach_fd(p[i].core, fd[i]));
        close(fd[i]);
    }
    uint64_t until = now_ms() + 3000;
    while (!vlink_session_path_validated(p[0].core, 1) || !vlink_session_path_validated(p[1].core, 1))
        CHECK(now_ms() < until && !pump(p));
    for (int path = 1; path >= 0; --path) {
        vlink_path_snapshot before[2], after;
        for (int i = 0; i < 2; ++i) {
            CHECK(!vlink_session_prefer_tcp(p[i].core, path));
            CHECK(!vlink_session_path_snapshot(p[i].core, path, &before[i]));
        }
        for (int i = 0; i < 2; ++i) {
            CHECK(!vlink_app_send(p[i].app, 1, "same", 4));
            expect(p, 1-i, "same", 4);
        }
        for (int i = 0; i < 2; ++i) {
            CHECK(!vlink_session_path_snapshot(p[i].core, path, &after));
            CHECK(after.validated && after.active && after.sent_packets > before[i].sent_packets);
            CHECK(after.received_packets > before[i].received_packets);
            CHECK(p[i].connected == 1 && status(p[i].app).generation == 1);
        }
    }
}

static void exclusive(vlink_session *core) {
    uint8_t buf[32], tag;
    size_t len = 99;
    vlink_stream *stream = NULL;
    vlink_channel *view = NULL;
    CHECK(vlink_session_release(core) != 0); /* cannot release the private pin */
    CHECK(!vlink_session_retain(core) && !vlink_session_release(core));
    CHECK(vlink_session_enable_messages(core) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_session_send_message_ex(core, VLINK_MSG_CONTROL, "x", 1) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_session_recv_message_ex(core, &tag, buf, sizeof buf, &len) == VLINK_E_WOULD_BLOCK && !len);
    CHECK(vlink_result_from_reason(vlink_session_send(core, "x", 1)) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_result_from_reason(vlink_session_finish(core)) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_session_recv(core, buf, sizeof buf));
    CHECK(vlink_result_from_reason(vlink_session_send_datagram(core, VLINK_LANE_R, 0, 0, "x", 1))
          == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_session_recv_datagram(core, NULL, NULL, buf, sizeof buf));
    CHECK(vlink_channel_open(core, VLINK_CHANNEL_REALTIME, &view) == VLINK_E_WOULD_BLOCK && !view);
    CHECK(vlink_result_from_reason(vlink_session_file_begin(core)) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_session_file_space(core) && !vlink_session_file_read(core, buf, sizeof buf));
    CHECK(vlink_result_from_reason(vlink_stream_open(core, "other", &stream)) == VLINK_E_WOULD_BLOCK && !stream);
    CHECK(!vlink_session_send_probe(core, 1)); /* transport control still works */
}

static void messages_and_rebind(void) {
    side p[2]; setup(p);
    vlink_app_budget pool = {1000000, 0};
    p[0].opt.budget = &pool;
    p[1].opt.rx_bytes = 4096;
    start(p, VLINK_TRANSPORT_UDP);
    ready(p);
    vlink_app_session *s = p[0].app, *other = NULL;
    CHECK(pool.used && status(s).max_message == 4096 && status(s).max_datagram == 1100);
    CHECK(vlink_app_bind_core(p[0].core, &p[0].opt, &other) == VLINK_E_WOULD_BLOCK && !other);
    exclusive(p[0].core);
    uint32_t kind;
    uint64_t gen;
    CHECK(!vlink_app_next_event(s, &kind, &gen) && kind == VLINK_APP_STATE_CHANGED && gen == 1);
    CHECK(!vlink_app_next_event(s, &kind, &gen) && kind == VLINK_APP_WRITABLE);
    CHECK(vlink_app_next_event(s, &kind, &gen) == VLINK_E_WOULD_BLOCK);
    uint8_t data[4097] = {12, 34};
    CHECK(vlink_app_send(s, 1, data, sizeof data) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_app_send(s, 1, data, 4096));
    CHECK(!vlink_app_send(s, 1, NULL, 0));
    CHECK(vlink_app_send(s, 1, NULL, 0) == VLINK_E_WOULD_BLOCK);
    CHECK(status(s).queued_frames == 2 && status(s).queued_bytes > 4096);
    expect(p, 1, data, 4096);
    expect(p, 1, NULL, 0);
    CHECK(!vlink_app_next_event(s, &kind, &gen) && kind == VLINK_APP_WRITABLE);
    CHECK(!vlink_app_send_latest(s, 1, 7, 0, "old", 3));
    CHECK(!vlink_app_send_latest(s, 1, 7, 0, "new", 3));
    size_t len = 0;
    uint64_t until = now_ms() + 3000;
    while (vlink_app_recv_latest(p[1].app, 1, NULL, 0, &len) == VLINK_E_WOULD_BLOCK)
        CHECK(now_ms() < until && !pump(p));
    CHECK(len == 3 && !vlink_app_recv_latest(p[1].app, 1, data, sizeof data, &len));
    CHECK(!memcmp(data, "new", 3));
    external_path(p);

    CHECK(!vlink_app_send(s, 1, "never replay", 12));
    vlink_session_close(p[0].core);
    CHECK(vlink_app_send(s, 1, NULL, 0) == VLINK_E_CLOSED);
    CHECK(vlink_app_step(s, now_ms(), 1) == VLINK_E_CLOSED);
    CHECK(status(s).state == VLINK_APP_OFFLINE && !status(s).queued_frames);
    CHECK(!vlink_app_next_event(s, &kind, &gen) && kind == VLINK_APP_STATE_CHANGED && gen == 1);
    CHECK(vlink_app_next_event(s, &kind, &gen) == VLINK_E_WOULD_BLOCK);
    vlink_app_destroy(p[1].app);
    p[1].app = NULL;
    vlink_session *fresh = NULL;
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = "127.0.0.1";
    d.tcp_port = vlink_node_tcp_port(p[1].node);
    d.transport = VLINK_TRANSPORT_TCP;
    CHECK(!vlink_dial_peer(p[0].node, p[0].expected, &d, &fresh));
    CHECK(!vlink_session_enable_messages(fresh));
    vlink_channel *prior = NULL;
    CHECK(!vlink_channel_open(fresh, VLINK_CHANNEL_REALTIME, &prior));
    until = now_ms() + 3000;
    /* Deliberately let a complete HELLO enter the ordinary queue before
     * handing it over. The earlier borrowed view must lose its I/O rights. */
    CHECK(!p[0].messages && !p[1].messages);
    while (p[0].connected != 2 || !p[0].messages) CHECK(now_ms() < until && !pump(p));
    CHECK(!vlink_app_rebind_core(s, fresh, until));
    CHECK(vlink_channel_send(prior, "x", 1) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_channel_recv(prior, data, sizeof data, &len) == VLINK_E_WOULD_BLOCK);
    ready(p);
    CHECK(status(s).generation == 2);
    CHECK(vlink_app_send(s, 1, "stale", 5) == VLINK_E_REJECTED);
    CHECK(!vlink_app_send(s, 2, "fresh", 5));
    expect(p, 1, "fresh", 5);
    CHECK(!vlink_node_forget_peer(p[0].node, p[0].expected));
    CHECK(status(s).state == VLINK_APP_CLOSED && status(s).last_result == VLINK_E_NOT_PAIRED);
    CHECK(!vlink_app_next_event(s, &kind, &gen) && kind == VLINK_APP_STATE_CHANGED && gen == 2);
    CHECK(vlink_app_next_event(s, &kind, &gen) == VLINK_E_WOULD_BLOCK);
    teardown(p);
    CHECK(!pool.used);
}

/* A successful transport handshake with a different device must not transfer
 * the old grant. The caller retains the new connection on failed rebind. */
static void reject_other_device(void) {
    side p[2], q[2]; setup(p);
    start(p, VLINK_TRANSPORT_UDP);
    ready(p);
    vlink_app_session *s = p[0].app;
    vlink_session_close(p[0].core);
    CHECK(vlink_app_step(s, now_ms(), 1) == VLINK_E_CLOSED);
    CHECK(status(s).state == VLINK_APP_OFFLINE);
    unsigned calls = p[0].calls;
    setup(q);
    CHECK(strcmp(p[0].expected, q[0].expected));
    vlink_session *fresh = NULL;
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    char *pairing = vlink_pairing_text(q[1].node, 60);
    CHECK(pairing);
    d.pairing_text = pairing;
    d.host = "127.0.0.1";
    d.transport = VLINK_TRANSPORT_UDP;
    CHECK(!vlink_dial(q[0].node, &d, &fresh));
    vlink_free(pairing);
    CHECK(!vlink_session_retain(fresh) && !vlink_session_enable_messages(fresh));
    uint64_t until = now_ms() + 3000;
    while (!q[0].connected) CHECK(now_ms() < until && !pump(q));
    CHECK(vlink_app_rebind_core(s, fresh, until) == VLINK_E_IDENTITY);
    CHECK(status(s).state == VLINK_APP_CLOSED && status(s).last_result == VLINK_E_IDENTITY);
    CHECK(status(s).generation == 1 && p[0].calls == calls);
    CHECK(!vlink_app_bind_core(fresh, &q[0].opt, &q[0].app));
    CHECK(!vlink_session_release(fresh));
    ready(q);
    teardown(q);
    teardown(p);
}

/* Hold the only receive slot while a burst and END arrive, then verify FIFO. */
static void slow_reader(void) {
    side p[2]; setup(p);
    p[0].opt.max_pending_frames = 64;
    start(p, VLINK_TRANSPORT_TCP);
    ready(p);
    for (uint32_t seq = 0; seq < 64; ++seq)
        CHECK(!vlink_app_send(p[0].app, 1, &seq, sizeof seq));
    CHECK(vlink_app_send(p[0].app, 1, NULL, 0) == VLINK_E_WOULD_BLOCK);
    uint64_t until = now_ms() + 3000;
    CHECK(!vlink_app_drain(p[0].app, until));
    while (status(p[0].app).queued_frames) CHECK(now_ms() < until && !pump(p));
    for (int i = 0; i < 16; ++i) CHECK(!pump(p));
    CHECK(status(p[1].app).state == VLINK_APP_READY);
    exclusive(p[1].core);
    CHECK(!p[0].messages && !p[1].messages);
    for (uint32_t seq = 0; seq < 64; ++seq) expect(p, 1, &seq, sizeof seq);
    while (status(p[0].app).state != VLINK_APP_CLOSED || status(p[1].app).state != VLINK_APP_CLOSED)
        CHECK(now_ms() < until && !pump(p));
    CHECK(!status(p[0].app).last_result && !status(p[1].app).last_result);
    teardown(p);
}

static void policy_and_close(void) {
    side p[2]; setup(p);
    p[1].grant = VLINK_APP_MESSAGE;
    start(p, VLINK_TRANSPORT_TCP);
    ready(p);
    CHECK(!status(p[0].app).max_datagram);
    CHECK(status(p[0].app).backend_features == (VLINK_APP_LATEST | VLINK_APP_MESSAGE));
    CHECK(status(p[0].app).allowed_features == p[0].grant);
    CHECK(status(p[0].app).peer_features == VLINK_APP_MESSAGE);
    uint8_t *large = malloc(VLINK_MESSAGE_MAX);
    CHECK(large && status(p[0].app).max_message == VLINK_MESSAGE_MAX);
    for (size_t j = 0; j < VLINK_MESSAGE_MAX; ++j) large[j] = (uint8_t)j;
    /* A short frame followed by the maximum frame crosses the reader window. */
    CHECK(!vlink_app_send(p[1].app, 1, "prefix", 6));
    CHECK(!vlink_app_send(p[1].app, 1, large, VLINK_MESSAGE_MAX));
    expect(p, 0, "prefix", 6);
    expect(p, 0, large, VLINK_MESSAGE_MAX);
    free(large);
    CHECK(vlink_app_send_latest(p[0].app, 1, 0, 0, "x", 1) == VLINK_E_UNSUPPORTED);
    CHECK(!vlink_app_send(p[0].app, 1, "pending", 7));
    p[0].grant = 0;
    CHECK(vlink_app_step(p[0].app, now_ms(), 1) == VLINK_E_REJECTED);
    CHECK(!status(p[0].app).queued_frames && status(p[0].app).state == VLINK_APP_CLOSED);
    vlink_node_close(p[1].node); p[1].node = NULL;
    CHECK(status(p[1].app).state == VLINK_APP_CLOSED);
    CHECK(vlink_app_send(p[1].app, 1, NULL, 0) == VLINK_E_CLOSED);
    teardown(p);

    for (unsigned mode = 0; mode < 3; ++mode) {
        setup(p);
        if (!mode) p[1].opt.service = "other";
        if (mode == 1) { p[1].grant = VLINK_APP_MESSAGE; p[0].opt.required_features |= VLINK_APP_LATEST; }
        if (mode == 2) p[0].grant = 0;
        start(p, VLINK_TRANSPORT_UDP);
        uint64_t until = now_ms() + 3000;
        vlink_result r;
        while (!(r = pump(p))) CHECK(now_ms() < until);
        CHECK(r == (mode == 1 ? VLINK_E_UNSUPPORTED : VLINK_E_REJECTED));
        CHECK(!status(p[0].app).generation && (!p[1].app || !status(p[1].app).generation));
        teardown(p);
    }
}

static void drain_and_deadlines(void) {
    side p[2]; setup(p);
    vlink_app_session *out = NULL;
    vlink_app_options opt = p[0].opt;
    opt.allow = NULL;
    CHECK(vlink_app_bind_core(NULL, &opt, &out) == VLINK_E_INVALID_ARGUMENT && !out);
    vlink_app_budget tiny = {1, 0};
    opt = p[0].opt; opt.budget = &tiny;
    CHECK(vlink_app_bind_core(NULL, &opt, &out) == VLINK_E_WOULD_BLOCK && !out && !tiny.used);
    p[0].opt.authorize_deadline_ms = 42;
    start(p, VLINK_TRANSPORT_UDP);
    CHECK(vlink_app_step(p[0].app, 42, 1) == VLINK_E_TIMEOUT && !p[0].calls);
    teardown(p);
    setup(p);
    start(p, VLINK_TRANSPORT_UDP);
    ready(p);
    CHECK(!vlink_app_send(p[0].app, 1, "last", 4));
    uint64_t until = now_ms() + 3000;
    CHECK(!vlink_app_drain(p[0].app, until));
    CHECK(vlink_app_send(p[0].app, 1, NULL, 0) == VLINK_E_CLOSED);
    expect(p, 1, "last", 4);
    while (status(p[0].app).state != VLINK_APP_CLOSED || status(p[1].app).state != VLINK_APP_CLOSED) {
        CHECK(now_ms() < until);
        vlink_result r = pump(p);
        if (r) fprintf(stderr, "drain: result %d, endpoints %u/%d %u/%d\n", r,
                       status(p[0].app).state, status(p[0].app).last_result,
                       status(p[1].app).state, status(p[1].app).last_result);
        CHECK(!r);
    }
    CHECK(!status(p[0].app).last_result && !status(p[1].app).last_result);
    teardown(p);
}

/* Keep polling the responder but defer its final step until the initiator's
 * ACK and connection close have both arrived. This must be a clean drain. */
static void final_ack_and_close(vlink_transport transport) {
    side p[2]; setup(p);
    start(p, transport);
    ready(p);
    uint64_t until = now_ms() + 3000;
    CHECK(!vlink_app_drain(p[0].app, until));
    while (status(p[1].app).state != VLINK_APP_DRAINING) CHECK(now_ms() < until && !pump(p));
    while (status(p[0].app).state != VLINK_APP_CLOSED) {
        CHECK(now_ms() < until && !vlink_poll(p[1].node, 0) && !vlink_poll(p[0].node, 0));
        CHECK(!vlink_app_step(p[0].app, now_ms(), 4));
    }
    while (vlink_session_get_state(p[1].core) != VLINK_CLOSED) {
        CHECK(now_ms() < until && !vlink_poll(p[0].node, 0) && !vlink_poll(p[1].node, 0));
    }
    CHECK(!vlink_app_step(p[1].app, now_ms(), 4));
    CHECK(status(p[1].app).state == VLINK_APP_CLOSED && !status(p[1].app).last_result);
    teardown(p);
}

int main(void) {
    messages_and_rebind();
    reject_other_device();
    slow_reader();
    policy_and_close();
    drain_and_deadlines();
    final_ack_and_close(VLINK_TRANSPORT_UDP);
    final_ack_and_close(VLINK_TRANSPORT_TCP);
    puts("app_session: authenticated UDP/UDS/TCP, policy, limits, recovery and lifecycle passed");
    return 0;
}
