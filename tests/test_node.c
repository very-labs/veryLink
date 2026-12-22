#include <stdlib.h>
#include <string.h>

#include "test.h"
#include "vlink/vlink.h"

void test_node(void);

typedef struct server_state {
    vlink_session *session;
    int accepted;
    size_t got;
    uint8_t *buf;
} server_state;

static void on_accept(void *ctx, vlink_session *session) {
    server_state *st = (server_state *)ctx;
    st->session = session;
    st->accepted = 1;
}

static void on_client_state(void *ctx, vlink_session *session, vlink_session_state state,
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

typedef struct redial_ctx {
    vlink_node *node;
    uint16_t port;
    vlink_session *next;
} redial_ctx;

static void redial(void *ctx, vlink_session *s, vlink_session_state state, const char *why) {
    redial_ctx *r = ctx;
    if (state != VLINK_CLOSED) return;
    CHECK(!vlink_connect(r->node, "127.0.0.1", r->port, NULL, NULL, &r->next));
    CHECK(r->next != s && vlink_session_get_state(s) == VLINK_CLOSED);
    CHECK(why && why[0]);
}

static void test_session_pins(vlink_node *node, uint16_t port) {
    redial_ctx r = {node, port, NULL};
    vlink_session *s = NULL, *extra = NULL;
    CHECK(!vlink_connect(node, "127.0.0.1", port, redial, &r, &s));
    vlink_session_close(s);
    for (int i = 0; i < 20 && !r.next; i++) CHECK(!vlink_poll(node, 1));
    CHECK(r.next != NULL);
    if (!r.next) return;
    CHECK(vlink_session_release(r.next) == -1);
    CHECK(!vlink_session_retain(r.next));
    CHECK(!vlink_session_retain(r.next));
    vlink_session_close(r.next);
    CHECK(!vlink_poll(node, 1));
    CHECK(!vlink_session_release(r.next));
    for (int i = 0; i < 24; i++) {
        CHECK(!vlink_connect(node, "127.0.0.1", port, NULL, NULL, &extra));
        CHECK(extra != r.next && vlink_session_get_state(r.next) == VLINK_CLOSED);
        vlink_session_close(extra);
        CHECK(!vlink_poll(node, 1));
    }
    CHECK(!vlink_session_release(r.next));
}

static void test_options(void) {
    struct future { vlink_options base; uint64_t extra; } opts = {VLINK_OPTIONS_INIT, 17};
    vlink_node *n = NULL;
    CHECK(vlink_open(NULL, &n) == VLINK_E_INVALID_ARGUMENT && !n);
    CHECK(vlink_open(&opts.base, NULL) == VLINK_E_INVALID_ARGUMENT);
    CHECK(vlink_open(&opts.base, &n) == VLINK_E_IDENTITY && !n);
    opts.base.struct_size = offsetof(vlink_options, config) + sizeof(vlink_config) - 1;
    CHECK(vlink_open(&opts.base, &n) == VLINK_E_INVALID_ARGUMENT && !n);
    opts.base.struct_size = sizeof opts;
    opts.base.version++;
    CHECK(vlink_open(&opts.base, &n) == VLINK_E_UNSUPPORTED && !n);
    opts.base.version = 1;
    opts.base.config.insecure_no_aead = 1;
    opts.base.config.bind_addr = "invalid";
    CHECK(vlink_open(&opts.base, &n) == VLINK_E_INVALID_ARGUMENT && !n);
    opts.base.config.bind_addr = "127.0.0.1";
    CHECK(vlink_open(&opts.base, &n) == VLINK_OK && n && vlink_node_udp_port(n));
    CHECK(opts.extra == 17);
    vlink_node_close(n);
    for (int code = VLINK_E_UNKNOWN; code <= VLINK_OK; code++) {
        CHECK(vlink_result_from_reason(vlink_error_string((vlink_result)code)) == code);
    }
    CHECK(vlink_result_from_reason(NULL) == VLINK_OK);
    CHECK(vlink_result_from_reason("busy") == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_result_from_reason("new-reason") == VLINK_E_UNKNOWN);
    CHECK(!strcmp(vlink_error_string((vlink_result)-999), "unknown"));
}

void test_node(void) {
    vlink_config cfg;
    vlink_node *server;
    vlink_node *client;
    vlink_session *session = NULL;
    server_state st;
    int client_state = VLINK_CONNECTING;
    char err[64];
    unsigned port;
    uint8_t *payload;
    uint8_t *out;
    size_t total = 100000;
    size_t got = 0;
    int i;

    test_options();
    memset(&cfg, 0, sizeof cfg);
    cfg.listen_port = 0;
    cfg.bind_addr = "127.0.0.1";
    cfg.insecure_no_aead = 1;

    server = vlink_node_open(&cfg, err, sizeof err);
    CHECK(server != NULL);
    if (!server) return;
    CHECK(vlink_local_port(server) != NULL);
    port = (unsigned)atoi(vlink_local_port(server));

    memset(&st, 0, sizeof st);
    vlink_node_set_accept(server, on_accept, &st);

    client = vlink_node_open(&cfg, err, sizeof err);
    CHECK(client != NULL);
    if (!client) {
        vlink_node_close(server);
        return;
    }

    CHECK(vlink_connect(client, "127.0.0.1", (uint16_t)port, on_client_state, &client_state,
                        &session) == NULL);
    CHECK(session != NULL);

    for (i = 0; i < 200 && (client_state != VLINK_OPEN || !st.accepted); i++) {
        CHECK(pump(client, server, 1) == 0);
    }
    CHECK(client_state == VLINK_OPEN);
    CHECK(st.accepted);
    CHECK(vlink_session_get_state(session) == VLINK_OPEN);

    payload = (uint8_t *)malloc(total);
    out = (uint8_t *)malloc(total);
    CHECK(payload && out);
    if (!payload || !out) goto done;
    for (i = 0; i < (int)total; i++) payload[i] = (uint8_t)(i * 7 + 3);

    CHECK(vlink_session_send(session, payload, total) == NULL);

    for (i = 0; i < 4000 && got < total; i++) {
        size_t n;
        CHECK(pump(client, server, 1) == 0);
        n = vlink_session_recv(st.session, out + got, total - got);
        got += n;
    }

    CHECK_EQ_U64(got, total);
    CHECK(memcmp(payload, out, total) == 0);

    vlink_session_close(session);
    for (i = 0; i < 200 && client_state != VLINK_CLOSED; i++) {
        CHECK(pump(client, server, 1) == 0);
    }
    CHECK(client_state == VLINK_CLOSED);
    test_session_pins(client, (uint16_t)port);

done:
    free(payload);
    free(out);
    vlink_node_close(client);
    vlink_node_close(server);
}
