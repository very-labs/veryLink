/* Two native streams: stall older history while the live tail advances. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <vlink/vlink.h>
#include <vsl/vsl_window_c.h>
#ifdef VSL_WINDOW_C_HAS_CACHE
#include <vsl/vsl_window_cache_c.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "window:%d %s\n", __LINE__, #x); exit(1); } } while (0)
#define OK(x) CHECK((x) == VSL_LIVE_OK)
#define STR(x) ((VslLiveString){x, sizeof(x)-1})
static const VslWindowIdentity identity = {7, 1, 1, 1, 1};
static vlink_node *desk, *phone;
static vlink_session *tx, *rx;
static uint64_t now = 1000;
typedef struct { vlink_stream *out, *in; } lane;
static lane history, tail;

static uint64_t tick(void *ctx) { (void)ctx; return now; }
static void accept_session(void *ctx, vlink_session *s) { (void)ctx; rx = s; }
static vlink_stream *service(void *ctx, vlink_session *s, const char *name, uint8_t ch) {
    (void)ctx;
    lane *l = !strcmp(name, "history") ? &history : &tail;
    CHECK(l == &history || !strcmp(name, "tail"));
    return l->in = vlink_stream_from_channel(s, ch);
}
static void pump(void) {
    CHECK(++now < 60000 && !vlink_poll(desk, 0) && !vlink_poll(phone, 0));
}
static void connect_pair(const char *a, const char *b, int paired) {
    vlink_options o = VLINK_OPTIONS_INIT;
    o.config.bind_addr = "127.0.0.1";
    o.config.now_ms = tick;
    o.config.identity_home = a;
    CHECK(!vlink_open(&o, &desk));
    o.config.identity_home = b;
    CHECK(!vlink_open(&o, &phone));
    rx = NULL;
    vlink_node_set_accept(phone, accept_session, NULL);
    vlink_node_set_service(phone, service, NULL);
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = o.config.bind_addr;
    d.udp_port = vlink_node_udp_port(phone);
    d.transport = VLINK_TRANSPORT_UDP;
    if (paired) CHECK(!vlink_dial_peer(desk, vlink_node_public_key(phone), &d, &tx));
    else {
        char *code = vlink_pairing_text(phone, 120);
        d.pairing_text = code;
        CHECK(code && !vlink_dial(desk, &d, &tx));
        vlink_free(code);
    }
    while (!rx || vlink_session_get_state(tx) != VLINK_OPEN || vlink_session_get_state(rx) != VLINK_OPEN) pump();
    history = tail = (lane){0};
    CHECK(!vlink_stream_open(tx, "history", &history.out));
    CHECK(!vlink_stream_open(tx, "tail", &tail.out));
    while (!vlink_stream_ready(history.out) || !vlink_stream_ready(tail.out)) pump();
    CHECK(history.in && tail.in);
}

static int send_part(lane l, VslLiveBytes b, size_t *sent) {
    size_t n = b.size - *sent;
    if (n > 4096) n = 4096;
    const char *err = vlink_stream_write(l.out, b.data + *sent, n);
    if (err) { CHECK(vlink_result_from_reason(err) == VLINK_E_WOULD_BLOCK); return 0; }
    *sent += n;
    return 1;
}

static VslWindowPage *transfer(lane l, VslLivePacket *packet, size_t sent) {
    VslWindowDecoder *decoder;
    VslWindowPage *page = NULL;
    VslLiveBytes b;
    size_t got = 0;
    OK(vsl_live_packet_bytes(packet, &b));
    OK(vsl_window_decoder_create(&decoder));
    while (!page) {
        if (sent < b.size) send_part(l, b, &sent);
        pump();
        uint8_t buf[1381];
        size_t n = vlink_stream_read(l.in, buf, sizeof buf), used;
        if (!n) continue;
        OK(vsl_window_decoder_feed(decoder, (VslLiveBytes){buf,n}, &used, &page));
        CHECK(used == n);
        got += n;
    }
    CHECK(got == b.size);
    vsl_window_decoder_destroy(decoder);
    vsl_live_packet_destroy(packet);
    return page;
}
static VslLivePacket *encode(VslWindowPage *page) {
    VslLivePacket *packet;
    OK(vsl_window_page_encode(page, &packet));
    vsl_window_page_destroy(page);
    return packet;
}
static void merge(VslWindow *w, VslWindowPage *page, VslWindowStatus expected) {
    VslWindowStatus s;
    OK(vsl_window_merge(w, page, &s));
    CHECK(s == expected);
    vsl_window_page_destroy(page);
}
static void catch_up(VslTimeline *t, VslWindow *w, size_t count) {
    VslWindowPosition pos;
    VslWindowBatch *batch;
    VslWindowBatchInfo info;
    OK(vsl_window_position(w, &pos));
    OK(vsl_timeline_resume(t, pos, 49152, 8, NULL, &batch));
    OK(vsl_window_batch_info(batch, &info));
    CHECK(info.count == count && !info.has_more);
    for (size_t i = 0; i < count; ++i) {
        VslLivePacket *packet;
        OK(vsl_window_batch_packet(batch, i, &packet));
        merge(w, transfer(tail, packet, 0), VSL_WINDOW_APPLIED);
    }
    vsl_window_batch_destroy(batch);
}
static void compare(VslTimeline *t, VslWindow *w, size_t n) {
    VslWindowPage *want, *got;
    VslWindowPageInfo info;
    uint64_t a, b;
    OK(vsl_timeline_latest(t, n, &want));
    OK(vsl_window_page_info(want, &info));
    OK(vsl_window_snapshot(w, info.coverage, &got));
    OK(vsl_window_page_digest(want, &a));
    OK(vsl_window_page_digest(got, &b));
    CHECK(a == b);
    vsl_window_page_destroy(want);
    vsl_window_page_destroy(got);
}
static void cleanup(const char *dir) {
    char path[128];
    snprintf(path, sizeof path, "%s/identity", dir); unlink(path);
    snprintf(path, sizeof path, "%s/peers", dir); unlink(path);
    CHECK(!rmdir(dir));
}
int main(void) {
    char a[] = "/tmp/vl-desk-XXXXXX", b[] = "/tmp/vl-phone-XXXXXX";
    CHECK(mkdtemp(a) && mkdtemp(b));
    connect_pair(a, b, 0);
    VslTimeline *t;
    VslWindow *w;
    VslWindowPage *p, *older;
    VslWindowPageInfo first;
    VslWindowStatus s;
    OK(vsl_timeline_create(identity, 65536, 4096, &t));
    OK(vsl_window_create(identity, 128, 512*1024, &w));
    char text[3072];
    memset(text, 'a', sizeof text);
    for (unsigned i = 1; i <= 1000; ++i)
        OK(vsl_timeline_append(t, i, i, (VslLiveString){text, sizeof text}, i));
    OK(vsl_timeline_latest(t, 50, &p));
    p = transfer(history, encode(p), 0);
    OK(vsl_window_page_info(p, &first));
    CHECK(first.count == 50 && first.position.tail == 1000);
    merge(w, p, VSL_WINDOW_APPLIED);
    OK(vsl_timeline_before(t, first.before, 50, &s, &older));
    CHECK(s == VSL_WINDOW_APPLIED);
    VslLivePacket *pending = encode(older);
    VslLiveBytes data;
    OK(vsl_live_packet_bytes(pending, &data));
    size_t sent = 0;
    while (sent < data.size && send_part(history, data, &sent)) pump();
    CHECK(sent && sent < data.size);
    OK(vsl_timeline_append(t, 1001, 1001, STR("新"), 1001));
    OK(vsl_timeline_append_text(t, 1001, 3, STR("消息"), 1002));
    OK(vsl_timeline_revise(t, 925, STR("updated"), 1003));
    OK(vsl_timeline_erase(t, 926, 1004));
    catch_up(t, w, 4);
    compare(t, w, 51);
    older = transfer(history, pending, sent);
    OK(vsl_window_merge(w, older, &s));
    CHECK(s == VSL_WINDOW_STALE);
    OK(vsl_timeline_refresh(t, older, &s, &p));
    CHECK(s == VSL_WINDOW_APPLIED);
    vsl_window_page_destroy(older);
    merge(w, transfer(history, encode(p), 0), VSL_WINDOW_APPLIED);
    compare(t, w, 100);
    vlink_node_close(phone); vlink_node_close(desk);
#ifdef VSL_WINDOW_C_HAS_CACHE
    char path[128];
    snprintf(path, sizeof path, "%s/pages.db", b);
    VslWindowCacheOptions opts;
    VslWindowCache *cache;
    uint32_t stored;
    OK(vsl_window_cache_options_init(&opts, sizeof opts));
    opts.path = (VslLiveString){path, strlen(path)};
    opts.host = STR("desk"); opts.user = STR("phone"); opts.subscription = STR("test");
    OK(vsl_window_cache_open(&opts, identity, &cache));
    OK(vsl_window_snapshot(w, (VslWindowRange){901,1001}, &p));
    OK(vsl_window_cache_store(cache, 0, p, 1, &stored)); CHECK(stored);
    vsl_window_page_destroy(p); vsl_window_cache_destroy(cache); vsl_window_destroy(w);
    OK(vsl_window_cache_open(&opts, identity, &cache));
    OK(vsl_window_cache_latest(cache, &p));
    OK(vsl_window_create(identity, 128, 512*1024, &w));
    merge(w, p, VSL_WINDOW_APPLIED);
    vsl_window_cache_destroy(cache);
    CHECK(!unlink(path));
    compare(t, w, 100);
    puts("offline window reopened");
#endif
    OK(vsl_timeline_revise(t, 1001, STR("final"), 1005));
    connect_pair(a, b, 1);
    catch_up(t, w, 1);
    compare(t, w, 100);
    printf("history stalled at %zu bytes; tail + stale refresh + reconnect OK\n", sent);
    vsl_window_destroy(w); vsl_timeline_destroy(t);
    vlink_node_close(phone); vlink_node_close(desk);
    cleanup(a); cleanup(b);
    return 0;
}
