#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "test.h"
#include "vlink/vlink.h"
#include "core/conn.h"

void test_vstream(void);

typedef struct pair {
    vlink_node *a;
    vlink_node *b;
    vlink_session *sa;
    vlink_session *sb;
    char dir_a[32];
    char dir_b[32];
} pair;

static vlink_stream *g_service_stream;
static int g_service_calls;

static vlink_stream *on_service(void *ctx, vlink_session *session, const char *service,
                               uint8_t channel) {
    (void)ctx;
    CHECK(strcmp(service, "echo") == 0);
    g_service_calls++;
    g_service_stream = vlink_stream_from_channel(session, channel);
    return g_service_stream;
}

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

static int open_pair(pair *p) {
    vlink_config cfg;
    char err[64];
    char *text;
    int i;

    memset(p, 0, sizeof *p);
    snprintf(p->dir_a, sizeof p->dir_a, "/tmp/vlink-va-XXXXXX");
    snprintf(p->dir_b, sizeof p->dir_b, "/tmp/vlink-vb-XXXXXX");
    if (!mkdtemp(p->dir_a) || !mkdtemp(p->dir_b)) return 0;
    memset(&cfg, 0, sizeof cfg);
    cfg.bind_addr = "127.0.0.1";
    cfg.identity_home = p->dir_a;
    cfg.identity_name = "srv";
    p->a = vlink_node_open(&cfg, err, sizeof err);
    cfg.identity_home = p->dir_b;
    cfg.identity_name = "cli";
    p->b = vlink_node_open(&cfg, err, sizeof err);
    if (!p->a || !p->b) return 0;
    vlink_node_set_accept(p->a, on_accept, &p->sa);
    vlink_node_set_service(p->a, on_service, NULL);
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

static void close_pair(pair *p) {
    vlink_node_close(p->b);
    vlink_node_close(p->a);
    cleanup_dir(p->dir_a);
    cleanup_dir(p->dir_b);
}

static void test_echo_stream(void) {
    pair p;
    vlink_stream *cli = NULL;
    uint8_t data[2048];
    uint8_t out[2048];
    size_t got = 0;
    int i;
    size_t k;

    g_service_calls = 0;
    CHECK(open_pair(&p) == 1);
    if (!p.a) return;

    CHECK(vlink_stream_open(p.sb, "echo", &cli) == NULL);
    CHECK(cli != NULL);
    for (i = 0; i < 2000 && !g_service_calls; i++) CHECK(pump(p.a, p.b, 1) == 0);
    CHECK_EQ_U64(g_service_calls, 1);
    CHECK(g_service_stream != NULL);
    CHECK(vlink_stream_ready(g_service_stream) == 1);
    CHECK(vlink_stream_ready(cli) == 1);

    for (k = 0; k < sizeof data; k++) data[k] = (uint8_t)(k * 31 + 7);
    CHECK(vlink_stream_write(cli, data, sizeof data) == NULL);

    for (i = 0; i < 4000 && got < sizeof data; i++) {
        uint8_t tmp[2048];
        size_t n = vlink_stream_read(g_service_stream, tmp, sizeof tmp);
        if (n) CHECK(vlink_stream_write(g_service_stream, tmp, n) == NULL);
        got += vlink_stream_read(cli, out + got, sizeof data - got);
        CHECK(pump(p.a, p.b, 1) == 0);
    }
    CHECK_EQ_U64(got, sizeof data);
    CHECK(memcmp(data, out, sizeof data) == 0);

    CHECK(vlink_stream_close(cli) == NULL);
    CHECK(pump(p.a, p.b, 4) == 0);
    CHECK(vlink_stream_eof(g_service_stream) == 1);

    close_pair(&p);
}

static vlink_stream *on_cross(void *ctx, vlink_session *s, const char *service, uint8_t channel) {
    vlink_stream **incoming = ctx;
    CHECK(!strcmp(service, "cross"));
    *incoming = vlink_stream_from_channel(s, channel);
    return *incoming;
}

static void test_cross_open(void) {
    pair p;
    vlink_stream *ao = NULL, *bo = NULL, *ai = NULL, *bi = NULL;
    if (!open_pair(&p)) { CHECK(0); return; }
    vlink_node_set_service(p.a, on_cross, &ai);
    vlink_node_set_service(p.b, on_cross, &bi);
    CHECK(!vlink_stream_open(p.sa, "cross", &ao));
    CHECK(!vlink_stream_open(p.sb, "cross", &bo));
    for (int i = 0; i < 1000 && (!vlink_stream_ready(ao) || !vlink_stream_ready(bo)); ++i)
        CHECK(!pump(p.a, p.b, 1));
    CHECK(ai && bi && ai != ao && bi != bo);
    CHECK(vlink_stream_ready(ao) && vlink_stream_ready(bo));
    CHECK(vlink_stream_write(ao, NULL, 1) != NULL);
    CHECK(!vlink_stream_write(ao, "A", 1));
    CHECK(!vlink_stream_write(bo, "B", 1));
    CHECK(!vlink_stream_close(ao));
    for (int i = 0; i < 1000 && !vlink_stream_eof(bi); ++i) CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_stream_eof(bi) && !vlink_stream_eof(bo));
    CHECK(!vlink_stream_write(bo, "C", 1));
    CHECK(!vlink_stream_close(bo));
    for (int i = 0; i < 1000 && !vlink_stream_eof(ai); ++i) CHECK(!pump(p.a, p.b, 1));
    char buf[4];
    CHECK(vlink_stream_read(bi, buf, sizeof buf) == 1 && buf[0] == 'A');
    CHECK(vlink_stream_read(ai, buf, sizeof buf) == 2 && !memcmp(buf, "BC", 2));
    close_pair(&p);
}

static void test_consumption_credit(void) {
    pair p;
    static uint8_t data[VL_MUX_WINDOW + 1];
    vlink_stream *cli = NULL;
    if (!open_pair(&p)) { CHECK(0); return; }
    g_service_stream = NULL;
    CHECK(!vlink_stream_open(p.sb, "echo", &cli));
    for (int i = 0; i < 1000 && !vlink_stream_ready(cli); ++i) CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_stream_ready(cli) && g_service_stream);
    /* Verify VLINK_MSG_CAPS capability negotiation unlocked v2 features on both sides */
    uint32_t expected_caps = VLINK_CAP_ABS_FLOW | VLINK_CAP_CHAN_PRIO | VLINK_CAP_CHAN_ABORT | VLINK_CAP_VARINT_CH;
    for (int i = 0; i < 200 && (vlink_session_negotiated_caps(p.sa) & expected_caps) != expected_caps; ++i)
        CHECK(!pump(p.a, p.b, 1));
    CHECK((vlink_session_negotiated_caps(p.sa) & expected_caps) == expected_caps);
    CHECK((vlink_session_negotiated_caps(p.sb) & expected_caps) == expected_caps);
    /* Verify zero-downtime VLDRAIN signal propagates without interrupting active streams */
    CHECK(!vlink_session_peer_draining(p.sb));
    CHECK(vlink_session_send_drain(p.sa, 30) == VLINK_OK);
    for (int i = 0; i < 200 && !vlink_session_peer_draining(p.sb); ++i)
        CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_session_peer_draining(p.sb) == 1);
    /* Fill both 16-message application queues and never drain them. Neither
     * STREAM data, FIN nor the credit for a one-byte read may wait behind it. */
    for (int i = 0; i < 20; ++i) {
        CHECK(!vlink_session_send_message(p.sa, VLINK_MSG_TEXT, "a", 1));
        CHECK(!vlink_session_send_message(p.sb, VLINK_MSG_TEXT, "b", 1));
    }
    CHECK(!pump(p.a, p.b, 10));
    CHECK(vlink_stream_write(cli, data, sizeof data) != NULL);
    CHECK(!vlink_stream_write(cli, data, VL_MUX_WINDOW));
    CHECK(!vlink_stream_close(g_service_stream));
    vlink_stream_stats tx = {0}, rx = {0};
    CHECK(vlink_stream_get_stats(cli, &tx) == VLINK_E_INVALID_ARGUMENT);
    tx.struct_size = sizeof tx;
    rx.struct_size = sizeof rx;
    for (int i = 0; i < 8000 && (tx.acked != VL_MUX_WINDOW || !vlink_stream_eof(cli)); ++i) {
        CHECK(!pump(p.a, p.b, 1));
        CHECK(!vlink_stream_get_stats(cli, &tx));
    }
    CHECK(vlink_stream_eof(cli));
    CHECK(vlink_result_from_reason(vlink_stream_write(cli, "x", 1)) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_stream_get_stats(cli, &tx));
    CHECK(tx.written == VL_MUX_WINDOW && tx.window_blocks >= 1 && !tx.write_space && !tx.peer_read);
    CHECK(vlink_stream_read(g_service_stream, data, 1) == 1);
    for (int i = 0; i < 1000 && !tx.write_space; ++i) {
        CHECK(!pump(p.a, p.b, 1));
        CHECK(!vlink_stream_get_stats(cli, &tx));
    }
    CHECK(!vlink_stream_get_stats(g_service_stream, &rx));
    CHECK(tx.stream_id == rx.stream_id && tx.sent == VL_MUX_WINDOW && tx.acked == tx.sent);
    CHECK(tx.peer_read == 1 && tx.write_space == 1 && rx.received == tx.sent && rx.consumed == 1);
    CHECK(!rx.write_space);
    CHECK(vlink_result_from_reason(vlink_stream_write(cli, "xy", 2)) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_stream_write(cli, "x", 1));
    CHECK(!vlink_stream_close(cli));
    for (int i = 0; i < 1000 && !vlink_stream_eof(g_service_stream); ++i)
        CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_stream_eof(g_service_stream));
    CHECK(vlink_stream_read(g_service_stream, data, sizeof data) == VL_MUX_WINDOW && data[VL_MUX_WINDOW - 1] == 'x');
    close_pair(&p);
}

static void test_hotswap_and_stream_abort(void) {
    /* 1. Verify SO_REUSEPORT dual-node coexistence on the exact same TCP port + stop_accepting */
    vlink_options oa = VLINK_OPTIONS_INIT, ob = VLINK_OPTIONS_INIT;
    oa.config.bind_addr = "127.0.0.1";
    oa.config.tcp_port = 39481;
    oa.config.insecure_no_aead = 1;
    oa.disable_udp = 1;
    oa.reuse_port = 1;

    vlink_node *na = NULL, *nb = NULL;
    CHECK(vlink_open(&oa, &na) == VLINK_OK && na != NULL);
    CHECK(vlink_node_tcp_port(na) == 39481);

    ob = oa;
    CHECK(vlink_open(&ob, &nb) == VLINK_OK && nb != NULL);
    CHECK(vlink_node_tcp_port(nb) == 39481);

    vlink_node_stop_accepting(na);
    CHECK(vlink_node_tcp_port(nb) == 39481);
    vlink_node_close(na);
    vlink_node_close(nb);

    /* 2. Verify VLCAPS + VLDRAIN do NOT pollute appq, and CHAN_ABORT cancels stream cleanly */
    pair p;
    if (!open_pair(&p)) { CHECK(0); return; }
    g_service_stream = NULL;
    vlink_stream *cli = NULL;
    CHECK(!vlink_stream_open(p.sb, "echo", &cli));
    for (int i = 0; i < 1000 && !vlink_stream_ready(cli); ++i) CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_stream_ready(cli) && g_service_stream);
    for (int i = 0; i < 200 && !(vlink_session_negotiated_caps(p.sa) & VLINK_CAP_CHAN_ABORT); ++i)
        CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_session_negotiated_caps(p.sa) & VLINK_CAP_CHAN_ABORT);

    CHECK(vlink_session_send_drain(p.sa, 15) == VLINK_OK);
    for (int i = 0; i < 200 && !vlink_session_peer_draining(p.sb); ++i) CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_session_peer_draining(p.sb) == 1);
    uint8_t dummy_type = 0, dummy_buf[32];
    size_t dummy_len = 0;
    CHECK(vlink_session_recv_message_ex(p.sb, &dummy_type, dummy_buf, sizeof dummy_buf, &dummy_len) == VLINK_E_WOULD_BLOCK);

    vlink_stream_set_priority(cli, 4);
    CHECK(!vlink_stream_write(cli, "hello-abort", 11));
    CHECK(!pump(p.a, p.b, 5));
    vlink_stream_abort(cli);
    for (int i = 0; i < 200 && !vlink_stream_eof(g_service_stream); ++i) CHECK(!pump(p.a, p.b, 1));
    CHECK(vlink_stream_eof(g_service_stream));
    CHECK(!vlink_stream_close(g_service_stream));
    close_pair(&p);
}

void test_vstream(void) {
    test_echo_stream();
    test_cross_open();
    test_consumption_credit();
    test_hotswap_and_stream_abort();
}
