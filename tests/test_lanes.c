#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
#include "vlink/vlink.h"

void test_lanes(void);

typedef struct pair {
    vlink_node *a;
    vlink_node *b;
    vlink_session *sa;
    vlink_session *sb;
    char dir_a[32];
    char dir_b[32];
} pair;

static void on_accept(void *ctx, vlink_session *session) {
    vlink_session **out = (vlink_session **)ctx;
    *out = session;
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

/* Pairs two fresh nodes over the loopback with a QR text. */
static int open_pair(pair *p) {
    vlink_config cfg;
    char err[64];
    char *text;
    int i;

    memset(p, 0, sizeof *p);
    snprintf(p->dir_a, sizeof p->dir_a, "/tmp/vlink-la-XXXXXX");
    snprintf(p->dir_b, sizeof p->dir_b, "/tmp/vlink-lb-XXXXXX");
    if (!mkdtemp(p->dir_a) || !mkdtemp(p->dir_b)) return 0;

    memset(&cfg, 0, sizeof cfg);
    cfg.bind_addr = "127.0.0.1";
    cfg.identity_home = p->dir_a;
    cfg.identity_name = "lane-a";
    p->a = vlink_node_open(&cfg, err, sizeof err);
    cfg.identity_home = p->dir_b;
    cfg.identity_name = "lane-b";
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
            vlink_session_get_state(p->sb) == VLINK_OPEN &&
            vlink_session_paired(p->sa) && vlink_session_paired(p->sb))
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

static int64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return (int64_t)v;
}

/* Pointer updates are absolute and coalesced: only the newest position
 * matters, so a burst may arrive as fewer datagrams. */
static void test_pointer_coalescing(void) {
    pair p;
    uint8_t body[1200];
    uint8_t lane = 0;
    uint32_t seq = 0;
    size_t n;
    int i;
    int received = 0;
    int64_t last_x = 0;

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;

    for (i = 1; i <= 50; i++) {
        CHECK(vlink_send_pointer(p.sb, i * 7, i * 3, (uint32_t)i) == NULL);
    }
    CHECK(pump(p.a, p.b, 50) == 0);

    while ((n = vlink_session_recv_datagram(p.sa, &lane, &seq, body, sizeof body)) > 0) {
        CHECK_EQ_U64(n, 21);
        CHECK_EQ_U64(body[0], VLINK_MSG_POINTER);
        CHECK_EQ_U64(lane, VLINK_LANE_R);
        received++;
        last_x = be64(body + 1);
    }
    CHECK(received > 0);
    CHECK(received < 50); /* coalescing happened */
    CHECK_EQ_U64(last_x, 50 * 7);

    close_pair(&p);
}

/* Audio frames are not coalesced: each carries its capture timestamp. */
static void test_audio_frames(void) {
    pair p;
    uint8_t body[1200];
    uint8_t lane = 0;
    uint32_t seq = 0;
    size_t n;
    int i;
    int got = 0;
    uint32_t last = 0;

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;

    for (i = 1; i <= 5; i++) {
        uint8_t pcm[16];
        memset(pcm, (int)(0x10 + i), sizeof pcm);
        CHECK(vlink_send_audio(p.sb, (uint64_t)i * 20000, (uint32_t)i, pcm, sizeof pcm) == NULL);
        CHECK(pump(p.a, p.b, 4) == 0);
    }
    for (i = 0; i < 40 && got < 5; i++) {
        n = vlink_session_recv_datagram(p.sa, &lane, &seq, body, sizeof body);
        if (n == 0) {
            CHECK(pump(p.a, p.b, 1) == 0);
            continue;
        }
        CHECK_EQ_U64(n, 16 + 14);
        CHECK_EQ_U64(body[0], VLINK_MSG_AUDIO);
        CHECK_EQ_U64(lane, VLINK_LANE_R);
        CHECK(seq > last);
        last = seq;
        got++;
    }
    CHECK_EQ_U64(got, 5);

    close_pair(&p);
}

/* INPUT and TEXT share the control stream, so their order is preserved. */
static void test_message_order(void) {
    pair p;
    uint8_t type = 0;
    uint8_t body[256];
    size_t n;
    int i;
    static const uint8_t want_types[3] = {VLINK_MSG_INPUT, VLINK_MSG_TEXT, VLINK_MSG_INPUT};

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;

    CHECK(vlink_send_input(p.sb, (const uint8_t *)"down", 4) == NULL);
    CHECK(vlink_send_text(p.sb, "hello", 5) == NULL);
    CHECK(vlink_send_input(p.sb, (const uint8_t *)"up", 2) == NULL);

    for (i = 0; i < 3; i++) {
        n = 0;
        {
            int k;
            for (k = 0; k < 200 && n == 0; k++) {
                n = vlink_session_recv_message(p.sa, &type, body, sizeof body);
                if (n == 0) CHECK(pump(p.a, p.b, 1) == 0);
            }
        }
        CHECK(n > 0);
        CHECK_EQ_U64(type, want_types[i]);
    }

    close_pair(&p);
}

/* A file travels on the bulk stream while INPUT keeps using the control
 * stream: neither may block the other. */
static void test_file_transfer(void) {
    pair p;
    static uint8_t data[200000];
    static uint8_t out[200000];
    size_t got = 0;
    size_t i;
    int messages = 0;

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;

    for (i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 13 + 7);

    CHECK(vlink_session_file_begin(p.sb) == NULL);
    CHECK(vlink_session_file_write(p.sb, data, sizeof data) == NULL);
    CHECK(vlink_session_file_end(p.sb) == NULL);
    CHECK(vlink_send_input(p.sb, (const uint8_t *)"tap", 3) == NULL);

    for (i = 0; i < 20000 && got < sizeof data; i++) {
        size_t n;
        uint8_t type = 0;
        uint8_t body[64];
        if (pump(p.a, p.b, 1) != 0) break;
        n = vlink_session_file_read(p.sa, out + got, sizeof data - got);
        got += n;
        while (vlink_session_recv_message(p.sa, &type, body, sizeof body) > 0) {
            if (type == VLINK_MSG_INPUT) messages++;
        }
    }
    CHECK_EQ_U64(got, sizeof data);
    CHECK(memcmp(data, out, sizeof data) == 0);
    CHECK_EQ_U64(messages, 1);
    CHECK(vlink_session_file_eof(p.sa) == 1);

    close_pair(&p);
}

/* A second transfer on the same session, and a zero-byte file. */
static void test_file_repeat_and_empty(void) {
    pair p;
    static uint8_t data[50000];
    static uint8_t out[50000];
    size_t got;
    size_t i;

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;
    for (i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 5 + 1);

    for (i = 0; i < 2; i++) {
        got = 0;
        CHECK(vlink_session_file_begin(p.sb) == NULL);
        CHECK(vlink_session_file_write(p.sb, data, sizeof data) == NULL);
        CHECK(vlink_session_file_end(p.sb) == NULL);
        {
            int k;
            for (k = 0; k < 8000 && got < sizeof data; k++) {
                size_t n;
                CHECK(pump(p.a, p.b, 1) == 0);
                n = vlink_session_file_read(p.sa, out + got, sizeof data - got);
                got += n;
            }
        }
        CHECK_EQ_U64(got, sizeof data);
        CHECK(memcmp(data, out, sizeof data) == 0);
        CHECK(vlink_session_file_eof(p.sa) == 1);
        CHECK(pump(p.a, p.b, 20) == 0); /* let the FIN's ACK arrive */
    }

    /* Empty file: FIN at offset 0 must still signal EOF. */
    CHECK(vlink_session_file_begin(p.sb) == NULL);
    CHECK(vlink_session_file_end(p.sb) == NULL);
    {
        int k;
            for (k = 0; k < 2000 && !vlink_session_file_eof(p.sa); k++) CHECK(pump(p.a, p.b, 1) == 0);
    }
    CHECK(vlink_session_file_eof(p.sa) == 1);
    CHECK(pump(p.a, p.b, 20) == 0);

    close_pair(&p);
}

typedef struct event_log {
    vlink_node *node;
    vlink_session *expected;
    int connected, paired, messages, disconnected;
} event_log;

static void record_event(void *ctx, const vlink_event *ev) {
    event_log *log = ctx;
    CHECK(ev->struct_size == sizeof *ev && ev->incoming && ev->session == log->expected);
    CHECK(vlink_poll(log->node, 0) == -1);
    if (ev->type == VLINK_EVENT_DISCONNECTED) {
        CHECK(ev->reason && ev->result == VLINK_E_CLOSED);
        log->disconnected++;
        return;
    }
    CHECK(ev->result == VLINK_OK && !ev->reason);
    if (ev->type == VLINK_EVENT_CONNECTED) log->connected++;
    if (ev->type == VLINK_EVENT_PAIRED) {
        CHECK(log->connected == 1 && vlink_session_paired(ev->session));
        log->paired++;
    }
    if (ev->type == VLINK_EVENT_MESSAGE) log->messages++;
}

static void test_events(void) {
    pair p;
    size_t len;
    char buf[4];
    if (!open_pair(&p)) { CHECK(0); return; }
    event_log log = {p.a, p.sa, 0, 0, 0, 0};
    vlink_node_set_event_handler(p.a, record_event, &log);
    CHECK(!log.connected && vlink_next_timeout_ms(p.a) == 0);
    CHECK(vlink_session_enable_messages(p.sa) == VLINK_OK);
    CHECK(!vlink_send_text(p.sb, "one", 3));
    CHECK(!vlink_send_text(p.sb, "two", 3));
    CHECK(!pump(p.a, p.b, 20));
    CHECK(log.connected == 1 && log.paired == 1 && log.messages == 1);
    CHECK(vlink_session_recv_message_ex(p.sa, NULL, buf, 2, &len) == VLINK_E_BUFFER_TOO_SMALL);
    CHECK(!pump(p.a, p.b, 3) && log.messages == 1);
    CHECK(vlink_session_recv_message(p.sa, NULL, buf, sizeof buf) == 3);
    CHECK(vlink_session_recv_message(p.sa, NULL, buf, sizeof buf) == 3);
    CHECK(!vlink_send_text(p.sb, "last", 4));
    CHECK(!pump(p.a, p.b, 10) && log.messages == 2);
    vlink_session_close(p.sa);
    CHECK(!log.disconnected);
    CHECK(!pump(p.a, p.b, 5) && log.disconnected == 1);
    vlink_node_set_event_handler(p.a, NULL, NULL);
    close_pair(&p);
}

static void test_message_backpressure(void) {
    pair p;
    uint8_t type, buf[2] = {0};
    int got = 0;
    if (!open_pair(&p)) { CHECK(0); return; }
    size_t needed = 0;
    CHECK(vlink_session_enable_messages(p.sa) == VLINK_OK);
    CHECK(vlink_session_recv_message_ex(p.sa, &type, buf, sizeof buf, &needed) == VLINK_E_WOULD_BLOCK);
    for (uint8_t i = 0; i < 48; i++) {
        uint8_t payload[] = {i, 42};
        CHECK(!vlink_send_input(p.sb, payload, sizeof payload));
    }
    CHECK(!pump(p.a, p.b, 30)); /* hold the reader for three queue lengths */
    CHECK(!vlink_session_recv_message(p.sa, &type, buf, 1));
    CHECK(vlink_session_recv_message_ex(p.sa, &type, NULL, 0, &needed) == VLINK_E_BUFFER_TOO_SMALL);
    CHECK(needed == 2 && type == VLINK_MSG_INPUT);
    for (int i = 0; i < 100 && got < 48; i++) {
        size_t n = vlink_session_recv_message(p.sa, &type, buf, sizeof buf);
        if (!n) { pump(p.a, p.b, 1); continue; }
        if (n != 2 || type != VLINK_MSG_INPUT || buf[0] != got || buf[1] != 42) break;
        if (got == 0) CHECK(vlink_next_timeout_ms(p.a) == 0);
        got++;
    }
    CHECK_EQ_U64(got, 48);
    CHECK(vlink_session_send_message_ex(p.sb, VLINK_MSG_TEXT, NULL, 1) == VLINK_E_INVALID_ARGUMENT);
    CHECK(vlink_session_send_message_ex(p.sb, VLINK_MSG_TEXT, NULL, 0) == VLINK_OK);
    CHECK(!pump(p.a, p.b, 10));
    CHECK(vlink_session_recv_message_ex(p.sa, &type, NULL, 0, &needed) == VLINK_OK);
    CHECK(!needed && type == VLINK_MSG_TEXT);
    CHECK(vlink_session_recv_message_ex(p.sa, NULL, NULL, 1, &needed) == VLINK_E_INVALID_ARGUMENT);
    close_pair(&p);
}

/* Messages bigger than the old 4 KiB buffer now travel intact. */
static void test_large_message(void) {
    pair p;
    static uint8_t body[VLINK_MESSAGE_MAX];
    static uint8_t out[VLINK_MESSAGE_MAX];
    uint8_t type = 0;
    size_t n = 0;
    int i;

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;
    memset(body, 0x5a, sizeof body);
    CHECK(vlink_send_text(p.sb, (const char *)body, sizeof body) == NULL);
    for (i = 0; i < 500 && n == 0; i++) {
        n = vlink_session_recv_message(p.sa, &type, out, sizeof out);
        if (n == 0) CHECK(pump(p.a, p.b, 1) == 0);
    }
    if (n != sizeof body || memcmp(body, out, sizeof body) != 0)
        fprintf(stderr, "  large msg n=%zu first=%02x\n", n, out[0]);
    CHECK_EQ_U64(n, sizeof body);
    CHECK_EQ_U64(type, VLINK_MSG_TEXT);
    CHECK(memcmp(body, out, sizeof body) == 0);

    /* Beyond the reassembly limit must be refused up front, not silently. */
    CHECK(vlink_session_send_message(p.sb, VLINK_MSG_TEXT, body, 70000) != NULL);

    close_pair(&p);
}

/* Path API from the node: add, probe, switch, and keep the data flowing. */
static void test_node_paths(void) {
    pair p;
    unsigned port_a;
    unsigned port_b;
    int i;
    uint8_t data[1024];
    uint8_t out[1024];
    size_t got = 0;

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;
    port_a = (unsigned)atoi(vlink_local_port(p.a));
    port_b = (unsigned)atoi(vlink_local_port(p.b));
    CHECK(vlink_session_path_add(p.sb, "127.0.0.1", (uint16_t)port_a, 1) == 0);
    CHECK(vlink_session_path_add(p.sa, "127.0.0.1", (uint16_t)port_b, 1) == 0);
    CHECK_EQ_U64(vlink_session_path_count(p.sb), 2);
    CHECK(vlink_session_path_probe(p.sb, 1) == 0);

    for (i = 0; i < 2000 && !vlink_session_path_validated(p.sb, 1); i++) {
        CHECK(pump(p.a, p.b, 1) == 0);
    }
    CHECK_EQ_U64(vlink_session_path_validated(p.sb, 1), 1);
    CHECK(vlink_session_path_use(p.sb, 1) == 0);

    memset(data, 0x4e, sizeof data);
    CHECK(vlink_session_send(p.sb, data, sizeof data) == NULL);
    for (i = 0; i < 3000 && got < sizeof data; i++) {
        size_t n;
        CHECK(pump(p.a, p.b, 1) == 0);
        n = vlink_session_recv(p.sa, out + got, sizeof data - got);
        got += n;
    }
    CHECK_EQ_U64(got, sizeof data);
    CHECK(memcmp(data, out, sizeof data) == 0);

    close_pair(&p);
}

static void test_checkpoint_restore(void) {
    pair p;
    enum { TOTAL = 16385, SAVED = 5003 };
    uint8_t source[TOTAL], output[TOTAL], digest[32];
    vlink_checkpoint cp, wire;
    vlink_receiver *rx = NULL;
    vlink_transfer *tx = NULL;
    vlink_prefix *left = NULL, *right = NULL;
    vlink_transfer_progress progress;
    size_t n = 0;
    for (size_t i = 0; i < TOTAL; i++) source[i] = (uint8_t)(i * 17 + i / 251);
    if (!open_pair(&p)) { CHECK(0); return; }
    FILE *disk = tmpfile();
    if (!disk) { CHECK(0); close_pair(&p); return; }
    CHECK(!vlink_transfer_digest(source, TOTAL, digest));
    CHECK(!vlink_receiver_create(p.sa, TOTAL, digest, &rx));
    CHECK(!vlink_transfer_create(p.sb, TOTAL, &tx));
    CHECK(!vlink_transfer_write(tx, source, SAVED + 1024));
    CHECK(!pump(p.a, p.b, 50));
    CHECK(!vlink_receiver_read(rx, output, SAVED, &n) && n == SAVED);
    CHECK(fwrite(output, 1, n, disk) == SAVED && !fflush(disk) && !fsync(fileno(disk)));
    vlink_node_close(p.b);
    vlink_node_close(p.a);
    CHECK(!vlink_receiver_checkpoint(rx, &cp));
    CHECK(!vlink_transfer_get_progress(tx, &progress) && progress.state == VLINK_TRANSFER_FAILED);
    CHECK(!vlink_transfer_release(tx));
    vlink_receiver_release(rx);
    memset(output, 0, sizeof output);
    rewind(disk);
    CHECK(fread(output, 1, SAVED, disk) == SAVED);
    fclose(disk);

    vlink_config cfg = VLINK_CONFIG_INIT;
    cfg.bind_addr = "127.0.0.1";
    cfg.identity_home = p.dir_a;
    p.a = vlink_node_open(&cfg, NULL, 0);
    cfg.identity_home = p.dir_b;
    p.b = vlink_node_open(&cfg, NULL, 0);
    p.sa = p.sb = NULL;
    if (!p.a || !p.b) { CHECK(0); close_pair(&p); return; }
    vlink_node_set_accept(p.a, on_accept, &p.sa);
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = cfg.bind_addr;
    d.udp_port = vlink_node_udp_port(p.a);
    CHECK(!vlink_dial_peer(p.b, vlink_node_public_key(p.a), &d, &p.sb));
    for (int i = 0; i < 1000 && vlink_session_get_state(p.sb) == VLINK_CONNECTING; i++)
        pump(p.a, p.b, 1);
    CHECK(!pump(p.a, p.b, 10) && vlink_session_get_state(p.sa) == VLINK_OPEN);
    CHECK(vlink_prefix_create(&cp, TOTAL - 1, digest, &left) == VLINK_E_INTEGRITY && !left);
    wire = cp;
    wire.bytes[12] = 0xff;
    CHECK(vlink_prefix_create(&wire, TOTAL, digest, &left) == VLINK_E_INTEGRITY);
    CHECK(!vlink_prefix_create(&cp, TOTAL, digest, &left));
    CHECK(vlink_prefix_offset(left) == SAVED);
    CHECK(vlink_receiver_restore(p.sa, left, &rx) == VLINK_E_INTEGRITY && !rx);
    output[8] ^= 1;
    CHECK(!vlink_prefix_update(left, output, SAVED));
    CHECK(vlink_receiver_restore(p.sa, left, &rx) == VLINK_E_INTEGRITY && !rx);
    output[8] ^= 1;
    vlink_prefix_release(left);
    CHECK(!vlink_prefix_create(&cp, TOTAL, digest, &left));
    CHECK(!vlink_prefix_update(left, output, 123));
    CHECK(!vlink_prefix_update(left, output + 123, SAVED - 123));
    CHECK(vlink_prefix_update(left, output, 1) == VLINK_E_INVALID_ARGUMENT);
    CHECK(vlink_receiver_restore(p.sb, left, &rx) == VLINK_E_REJECTED && !rx);
    CHECK(!vlink_receiver_restore(p.sa, left, &rx) && vlink_receiver_bytes(rx) == SAVED);
    vlink_prefix_release(left);
    CHECK(!vlink_session_enable_messages(p.sb));
    CHECK(!vlink_session_send_message_ex(p.sa, VLINK_MSG_REQUEST, cp.bytes, sizeof cp.bytes));
    CHECK(!pump(p.a, p.b, 20));
    CHECK(!vlink_session_recv_message_ex(p.sb, NULL, wire.bytes, sizeof wire.bytes, &n) && n == 148);
    CHECK(!vlink_prefix_create(&wire, TOTAL, digest, &right));
    source[10] ^= 1;
    CHECK(!vlink_prefix_update(right, source, SAVED));
    CHECK(vlink_transfer_restore(p.sb, right, &tx) == VLINK_E_INTEGRITY && !tx);
    vlink_prefix_release(right);
    source[10] ^= 1;
    CHECK(!vlink_prefix_create(&wire, TOTAL, digest, &right));
    CHECK(!vlink_prefix_update(right, source, SAVED));
    CHECK(!vlink_transfer_restore(p.sb, right, &tx));
    vlink_prefix_release(right);
    CHECK(vlink_transfer_space(tx) == TOTAL - SAVED);
    CHECK(!vlink_transfer_write(tx, source + SAVED, TOTAL - SAVED));
    CHECK(!vlink_transfer_finish(tx));
    CHECK(!pump(p.a, p.b, 80));
    CHECK(!vlink_receiver_read(rx, output + SAVED, TOTAL - SAVED, &n) && n == TOTAL - SAVED);
    CHECK(!vlink_receiver_read(rx, output, 1, &n) && !n);
    CHECK(!memcmp(source, output, TOTAL) && vlink_receiver_bytes(rx) == TOTAL);
    CHECK(!vlink_transfer_get_progress(tx, &progress) && progress.state == VLINK_TRANSFER_DONE &&
          progress.acknowledged == TOTAL - SAVED);
    CHECK(!vlink_transfer_release(tx));
    vlink_receiver_release(rx);
    close_pair(&p);
}

static void test_verified_receive(void) {
    static const uint8_t empty_hash[32] = {
        0x0e,0x57,0x51,0xc0,0x26,0xe5,0x43,0xb2,0xe8,0xab,0x2e,0xb0,0x60,0x99,0xda,0xa1,
        0xd1,0xe5,0xdf,0x47,0x77,0x8f,0x77,0x87,0xfa,0xab,0x45,0xcd,0xf1,0x2f,0xe3,0xa8
    };
    uint8_t digest[32], data[4097], buf[127];
    size_t n;
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)i;
    CHECK(!vlink_transfer_digest(NULL, 0, digest) && !memcmp(empty_hash, digest, 32));
    CHECK(vlink_result_from_reason(vlink_error_string(VLINK_E_INTEGRITY)) == VLINK_E_INTEGRITY);
    for (int mode = 0; mode < 4; mode++) {
        pair p;
        vlink_receiver *r, *other;
        vlink_transfer *t;
        if (!open_pair(&p)) { CHECK(0); return; }
        size_t total = sizeof data, sent = mode == 1 ? total - 1 : total;
        if (mode == 2) total--;
        CHECK(!vlink_transfer_digest(data, total, digest));
        if (mode == 3) digest[0] ^= 1;
        CHECK(!vlink_receiver_create(p.sa, total, digest, &r));
        CHECK(vlink_receiver_create(p.sa, total, digest, &other) == VLINK_E_WOULD_BLOCK && !other);
        CHECK(vlink_transfer_create(p.sa, 4, &t) == VLINK_E_WOULD_BLOCK && !t);
        CHECK(vlink_receiver_read(r, buf, sizeof buf, &n) == VLINK_E_WOULD_BLOCK && n == 0);
        CHECK(!vlink_transfer_create(p.sb, sent, &t));
        CHECK(!vlink_transfer_write(t, data, sent) && !vlink_transfer_finish(t));
        CHECK(!pump(p.a, p.b, 50));
        CHECK(!vlink_session_file_read(p.sa, buf, sizeof buf));
        vlink_channel *bulk;
        CHECK(!vlink_channel_open(p.sa, VLINK_CHANNEL_BULK, &bulk));
        CHECK(vlink_channel_recv(bulk, buf, sizeof buf, &n) == VLINK_E_WOULD_BLOCK && !n);
        size_t got = 0;
        vlink_result result;
        do {
            result = vlink_receiver_read(r, buf, sizeof buf, &n);
            if (n) CHECK(got + n <= sent && !memcmp(data + got, buf, n));
            got += n;
        } while (!result && n && got <= sent);
        CHECK(result == (mode ? VLINK_E_INTEGRITY : VLINK_OK));
        CHECK(vlink_receiver_bytes(r) == got);
        CHECK(!vlink_transfer_release(t));
        vlink_receiver_release(r);
        if (!mode) {
            CHECK(got == total);
            CHECK(!vlink_receiver_create(p.sa, 0, empty_hash, &r));
            CHECK(vlink_receiver_read(r, buf, sizeof buf, &n) == VLINK_E_WOULD_BLOCK);
            CHECK(!vlink_transfer_create(p.sb, 0, &t) && !vlink_transfer_finish(t));
            CHECK(!pump(p.a, p.b, 50));
            CHECK(!vlink_receiver_read(r, buf, sizeof buf, &n) && !n);
            CHECK(!vlink_transfer_release(t));
            vlink_receiver_release(r);
            CHECK(!vlink_receiver_create(p.sa, 0, empty_hash, &r));
        }
        close_pair(&p);
        if (!mode) {
            CHECK(vlink_receiver_read(r, buf, sizeof buf, &n) == VLINK_E_CLOSED);
            vlink_receiver_release(r);
        }
    }
}

static void test_transfer_tasks(void) {
    pair p;
    vlink_transfer *first, *second, *skipped, *pending;
    vlink_transfer_progress status;
    char buf[16];
    if (!open_pair(&p)) { CHECK(0); return; }
    CHECK(!vlink_transfer_create(p.sb, 6, &first));
    CHECK(!vlink_transfer_create(p.sb, 20, &skipped));
    CHECK(!vlink_transfer_create(p.sb, 9, &second));
    CHECK(vlink_transfer_release(first) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_transfer_space(first) == 6 && !vlink_transfer_space(second));
    CHECK(vlink_transfer_write(second, "x", 1) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_transfer_cancel(skipped));
    CHECK(!vlink_transfer_get_progress(skipped, &status) && status.state == VLINK_TRANSFER_CANCELLED);
    CHECK(!vlink_transfer_release(skipped));
    CHECK(!vlink_session_file_space(p.sb) && vlink_session_file_write(p.sb, "x", 1));
    CHECK(vlink_transfer_write(first, "toolong", 7) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_transfer_write(first, "abc", 3));
    CHECK(vlink_transfer_finish(first) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_transfer_pause(first) && !vlink_transfer_space(first));
    CHECK(vlink_transfer_write(first, "def", 3) == VLINK_E_WOULD_BLOCK);
    CHECK(!pump(p.a, p.b, 10));
    CHECK(!vlink_transfer_get_progress(first, &status) && status.state == VLINK_TRANSFER_PAUSED &&
          status.submitted == 3 && status.acknowledged <= 3);
    CHECK(!vlink_transfer_resume(first) && !vlink_transfer_write(first, "def", 3));
    CHECK(!vlink_transfer_finish(first));
    CHECK(!vlink_transfer_get_progress(first, &status) && status.state == VLINK_TRANSFER_DRAINING);
    CHECK(!pump(p.a, p.b, 50));
    CHECK(!vlink_transfer_get_progress(first, &status) && status.state == VLINK_TRANSFER_DONE &&
          status.acknowledged == 6 && status.result == VLINK_OK);
    CHECK(vlink_session_file_read(p.sa, buf, sizeof buf) == 6 && !memcmp(buf, "abcdef", 6));
    CHECK(vlink_transfer_space(second) == 9);
    CHECK(!vlink_transfer_write(second, "part", 4));
    CHECK(!vlink_transfer_cancel(second));
    CHECK(!pump(p.a, p.b, 50));
    CHECK(!vlink_transfer_get_progress(second, &status) && status.state == VLINK_TRANSFER_CANCELLED &&
          status.acknowledged == 4 && status.submitted == 4 && status.total == 9);
    CHECK(vlink_session_file_read(p.sa, buf, sizeof buf) == 4 && !memcmp(buf, "part", 4));
    vlink_transfer *empty;
    CHECK(!vlink_transfer_create(p.sb, 0, &empty) && !vlink_transfer_finish(empty));
    CHECK(!pump(p.a, p.b, 50));
    CHECK(!vlink_transfer_get_progress(empty, &status) && status.state == VLINK_TRANSFER_DONE &&
          status.acknowledged == 0);
    CHECK(!vlink_transfer_release(empty));
    CHECK(!vlink_transfer_create(p.sb, 10, &pending));
    vlink_transfer *queued[15], *overflow = pending;
    for (int i = 0; i < 15; i++) CHECK(!vlink_transfer_create(p.sb, 10, &queued[i]));
    CHECK(vlink_transfer_create(p.sb, 10, &overflow) == VLINK_E_WOULD_BLOCK && !overflow);
    close_pair(&p);
    for (int i = 0; i < 15; i++) CHECK(!vlink_transfer_release(queued[i]));
    CHECK(!vlink_transfer_get_progress(pending, &status) && status.state == VLINK_TRANSFER_FAILED &&
          status.result == VLINK_E_CLOSED);
    CHECK(!vlink_transfer_release(first));
    CHECK(!vlink_transfer_release(second));
    CHECK(!vlink_transfer_release(pending));
}

static void test_business_channels(void) {
    pair p;
    vlink_channel *rx[5], *tx[5], *again;
    size_t n;
    uint8_t buf[8];
    if (!open_pair(&p)) { CHECK(0); return; }
    for (int k = 0; k < 5; k++) {
        CHECK(vlink_channel_open(p.sa, (vlink_channel_kind)k, &rx[k]) == VLINK_OK);
        CHECK(vlink_channel_open(p.sb, (vlink_channel_kind)k, &tx[k]) == VLINK_OK);
        CHECK(vlink_channel_recv(rx[k], buf, sizeof buf, &n) == VLINK_E_WOULD_BLOCK && !n);
    }
    CHECK(vlink_channel_open(p.sa, (vlink_channel_kind)8, &again) == VLINK_E_INVALID_ARGUMENT && !again);
    CHECK(vlink_channel_begin(tx[0]) == VLINK_E_UNSUPPORTED);
    CHECK(vlink_channel_send_latest(tx[1], 1, 50, "x", 1) == VLINK_E_UNSUPPORTED);
    CHECK(vlink_channel_send(tx[2], NULL, 0) == VLINK_E_INVALID_ARGUMENT);
    CHECK(vlink_channel_send(tx[3], "x", 1) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_channel_begin(tx[3]));
    CHECK(!vlink_channel_open(p.sb, VLINK_CHANNEL_BULK, &again) && again == tx[3]);
    CHECK(!vlink_channel_send(again, "bytes", 5));
    CHECK(!vlink_channel_end(again));
    CHECK(vlink_channel_send(again, "late", 4) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_channel_send_latest(tx[2], 1, 0, "old", 3));
    CHECK(!vlink_channel_send_latest(tx[4], 1, 0, "tele", 4));
    CHECK(!vlink_channel_send_latest(tx[2], 1, 0, "new", 3));
    CHECK(!vlink_channel_send(tx[0], NULL, 0));
    CHECK(!pump(p.a, p.b, 20));
    CHECK(!vlink_channel_recv(rx[0], NULL, 0, &n) && !n);
    CHECK(vlink_channel_recv(rx[4], buf, 2, &n) == VLINK_E_BUFFER_TOO_SMALL && n == 4);
    CHECK(!vlink_channel_recv(rx[4], buf, 8, &n) && n == 4 && !memcmp(buf, "tele", 4));
    CHECK(!vlink_channel_recv(rx[2], buf, 8, &n) && n == 3 && !memcmp(buf, "new", 3));
    CHECK(vlink_channel_recv(rx[2], buf, 8, &n) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_channel_recv(rx[3], buf, 2, &n) && n == 2);
    CHECK(!vlink_channel_recv(rx[3], buf + 2, 6, &n) && n == 3 && !memcmp(buf, "bytes", 5));
    CHECK(!vlink_channel_recv(rx[3], buf, 8, &n) && !n);
    /* Remove non-head records across wraparound without disturbing the other FIFO. */
    for (int batch = 0; batch < 3; batch++) {
        for (uint8_t j = 0; j < 14; j++) CHECK(!vlink_channel_send(tx[j % 2], &j, 1));
        CHECK(!pump(p.a, p.b, 15));
        for (int k = 1; k >= 0; k--) {
            CHECK(vlink_channel_recv(rx[k], NULL, 0, &n) == VLINK_E_BUFFER_TOO_SMALL && n == 1);
            for (int j = k; j < 14; j += 2)
                CHECK(!vlink_channel_recv(rx[k], buf, 8, &n) && n == 1 && buf[0] == j);
        }
    }
    vlink_session_close(p.sb);
    CHECK(vlink_channel_send(tx[0], "x", 1) == VLINK_E_CLOSED);
    close_pair(&p);
}

void test_lanes(void) {
    test_checkpoint_restore();
    test_verified_receive();
    test_transfer_tasks();
    test_business_channels();
    test_pointer_coalescing();
    test_audio_frames();
    test_message_order();
    test_message_backpressure();
    test_events();
    test_file_transfer();
    test_file_repeat_and_empty();
    test_large_message();
    test_node_paths();
}
