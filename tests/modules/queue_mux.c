/* One paired session, two virtual history readers, a bulk file and control echoes.
 * Compare SDK backpressure alone with an additional application window. */
#include <vlink/vlink.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "mux line %d: %s\n", __LINE__, #x); return 1; } } while (0)
enum { BLOCK = 512, WINDOW = 32 * 1024, TOTAL = 2 * 1024 * 1024, PROBES = 8 };
typedef struct {
    vlink_stream *out, *in;
    unsigned sent, consumed, credited, reported, peak;
    unsigned char ack[4];
    size_t ack_len;
} history;

static vlink_stream *accept_history(void *ctx, vlink_session *s, const char *name, uint8_t channel) {
    history *h = ctx;
    if (!strcmp(name, "quick")) ++h;
    else if (strcmp(name, "paused")) return NULL;
    h->in = vlink_stream_from_channel(s, channel);
    return h->in;
}

static void pattern(unsigned char *p, size_t n, unsigned offset, unsigned tag) {
    for (size_t i = 0; i < n; i++) {
        unsigned k = offset + (unsigned)i;
        p[i] = (unsigned char)(k + (k >> 8) + (k >> 16) + tag * 47);
    }
}

static int pump(history *h, unsigned tag, int paused, int credit) {
    unsigned char buf[BLOCK], want[BLOCK];
    if (credit) {
        h->ack_len += vlink_stream_read(h->out, h->ack + h->ack_len, 4 - h->ack_len);
        if (h->ack_len == 4) {
            unsigned n = 0;
            for (int i = 0; i < 4; i++) n = (n << 8) | h->ack[i];
            CHECK(n >= h->credited && n <= h->sent);
            h->credited = n;
            h->ack_len = 0;
        }
    }
    if (h->sent < TOTAL && (!credit || h->sent - h->credited + BLOCK <= WINDOW)) {
        pattern(buf, BLOCK, h->sent, tag);
        const char *err = vlink_stream_write(h->out, buf, BLOCK);
        if (!err) h->sent += BLOCK;
        else CHECK(vlink_result_from_reason(err) == VLINK_E_WOULD_BLOCK);
    }
    CHECK(h->consumed <= h->sent);
    if (credit) CHECK(h->sent - h->credited <= WINDOW);
    if (h->peak < h->sent - h->consumed) h->peak = h->sent - h->consumed;
    if (paused) return 0;
    size_t n = vlink_stream_read(h->in, buf, BLOCK);
    pattern(want, n, h->consumed, tag);
    CHECK(!memcmp(buf, want, n));
    h->consumed += (unsigned)n;
    if (credit && h->reported < h->consumed && (h->consumed - h->reported >= WINDOW/4 || h->consumed == TOTAL)) {
        for (int i = 0; i < 4; ++i) buf[i] = (unsigned char)(h->consumed >> (24-8*i));
        const char *err = vlink_stream_write(h->in, buf, 4);
        if (!err) h->reported = h->consumed;
        else CHECK(vlink_result_from_reason(err) == VLINK_E_WOULD_BLOCK);
    }
    return 0;
}

int queue_mux(vlink_node *a, vlink_node *b, vlink_session *tx, vlink_session *rx, uint64_t *now, int credit) {
    history h[2] = {0};
    vlink_channel *hub, *phone, *src, *dst;
    vlink_node_set_service(b, accept_history, h);
    CHECK(!vlink_channel_open(tx, VLINK_CHANNEL_CONTROL, &hub));
    CHECK(!vlink_channel_open(rx, VLINK_CHANNEL_CONTROL, &phone));
    CHECK(!vlink_channel_open(tx, VLINK_CHANNEL_BULK, &src));
    CHECK(!vlink_channel_open(rx, VLINK_CHANNEL_BULK, &dst));
    CHECK(!vlink_stream_open(tx, "paused", &h[0].out));
    CHECK(!vlink_stream_open(tx, "quick", &h[1].out));
    CHECK(!vlink_channel_begin(src));
    unsigned sent = 0, received = 0, probes = 0, worst = 0;
    int issued = 0, echoed = 0, ended = 0, eof = 0;
    for (int step = 1; step <= 60000; ++step) {
        ++*now;
        CHECK(!vlink_poll(a, 0) && !vlink_poll(b, 0));
        CHECK(vlink_session_get_state(tx) == VLINK_OPEN && vlink_session_get_state(rx) == VLINK_OPEN);
        if (!vlink_stream_ready(h[0].out) || !vlink_stream_ready(h[1].out)) continue;
        CHECK(h[0].in && h[1].in && !vlink_stream_eof(h[1].in));
        CHECK(!vlink_stream_eof(h[0].in));
        unsigned char buf[BLOCK], want[BLOCK];
        size_t n;
        if (!issued && probes < PROBES && h[1].consumed >= (probes+1)*128*1024) {
            unsigned char id = (unsigned char)probes;
            CHECK(!vlink_channel_send(phone, &id, 1));
            issued = step;
        }
        if (issued) {
            vlink_result r = vlink_channel_recv(echoed ? phone : hub, buf, sizeof buf, &n);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r) {
                CHECK(n == 1 && buf[0] == probes);
                if (!echoed) { CHECK(!vlink_channel_send(hub, buf, n)); echoed = 1; }
                else {
                    CHECK(!h[0].consumed && received < TOTAL && h[1].consumed < TOTAL);
                    unsigned ticks = (unsigned)(step-issued);
                    if (ticks > worst) worst = ticks;
                    ++probes; issued = echoed = 0;
                }
            }
        }
        CHECK(!pump(&h[0], 0, h[1].consumed < TOTAL, credit));
        CHECK(!pump(&h[1], 1, 0, credit));
        if (sent < TOTAL) {
            pattern(buf, BLOCK, sent, 2);
            vlink_result r = vlink_channel_send(src, buf, BLOCK);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r) sent += BLOCK;
        } else if (!ended) { CHECK(!vlink_channel_end(src)); ended = 1; }
        if (!eof) {
            vlink_result r = vlink_channel_recv(dst, buf, sizeof buf, &n);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r) {
                pattern(want, n, received, 2);
                CHECK(!memcmp(buf, want, n));
                received += (unsigned)n;
                if (!n) { CHECK(received == TOTAL); eof = 1; }
            }
        }
        if (eof && h[0].consumed == TOTAL && h[1].consumed == TOTAL) {
            if (credit && (h[0].credited < TOTAL || h[1].credited < TOTAL)) continue;
            CHECK(probes == PROBES);
            if (credit) CHECK(h[0].peak <= WINDOW && h[1].peak <= WINDOW);
            else CHECK(h[0].peak == 65536 && h[1].peak <= 65536);
            printf("complete: 3 x %u bytes, peak outstanding=%u/%u, echoes=%u worst=%u ticks\n",
                   TOTAL, h[0].peak, h[1].peak, probes, worst);
            return 0;
        }
    }
    fprintf(stderr, "mux deadline: %u/%u/%u bytes, echoes=%u\n", h[0].consumed, h[1].consumed, received, probes);
    return 1;
}
