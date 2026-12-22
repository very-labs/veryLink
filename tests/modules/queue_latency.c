/* Receiver-side backlog experiment. Same session, same history and polling cadence.
 * The echo is transport-only, not a decision or an actual cancellation. */
#include <vlink/vlink.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s\n", __LINE__, #x); return 1; } } while (0)
enum { COUNT = 64, CHUNK = 1024, HOLD_MS = 50, WINDOW = 8 };

static double ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1000000.0;
}

int queue_latency(vlink_node *hub, vlink_node *phone, vlink_session *a, vlink_session *b, int mode) {
    int split = mode == 1, window = mode == 2;
    vlink_channel *hc, *pc, *hi, *pi, *history, *reader;
    CHECK(!vlink_channel_open(a, VLINK_CHANNEL_CONTROL, &hc));
    CHECK(!vlink_channel_open(b, VLINK_CHANNEL_CONTROL, &pc));
    CHECK(!vlink_channel_open(a, VLINK_CHANNEL_INTERACTIVE, &hi));
    CHECK(!vlink_channel_open(b, VLINK_CHANNEL_INTERACTIVE, &pi));
    history = hi; reader = pi;
    if (split) {
        CHECK(!vlink_channel_open(a, VLINK_CHANNEL_BULK, &history));
        CHECK(!vlink_channel_open(b, VLINK_CHANNEL_BULK, &reader));
        CHECK(!vlink_channel_begin(history));
    }
    unsigned char bytes[COUNT * CHUNK], buf[CHUNK];
    char command[512], live[512];
    CHECK(fgets(command, sizeof command, stdin) && fgets(live, sizeof live, stdin));
    CHECK(fread(bytes, 1, sizeof bytes, stdin) == sizeof bytes);
    size_t received = 0, at_reply = 0, at_live = 0, len;
    size_t sent = window ? WINDOW * CHUNK : sizeof bytes, credited = 0;
    for (size_t i = 0; i < sent; i += CHUNK) CHECK(!vlink_channel_send(history, bytes+i, CHUNK));
    if (split) CHECK(!vlink_channel_end(history));
    double start = ms(), issued = 0, arrived = 0, reply = 0, update = 0, next_read = 0;
    int eof = !split;
    while (ms() - start < 3000) {
        CHECK(!vlink_poll(hub, 0) && !vlink_poll(phone, 0));
        CHECK(vlink_session_get_state(a) == VLINK_OPEN && vlink_session_get_state(b) == VLINK_OPEN);
        if (!issued && ms() - start >= 10) {
            issued = ms();
            next_read = issued + HOLD_MS;
            CHECK(!vlink_channel_send(pc, command, strlen(command)));
        }
        if (issued && (!arrived || (window && sent < sizeof bytes))) {
            vlink_result r = vlink_channel_recv(hc, buf, sizeof buf, &len);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r && arrived) {
                CHECK(window && len == 1 && buf[0] == ++credited);
                CHECK(!vlink_channel_send(history, bytes+sent, CHUNK));
                sent += CHUNK;
            } else if (!r) {
                arrived = ms();
                CHECK(len == strlen(command) && !memcmp(buf, command, len));
                CHECK(!vlink_channel_send(hc, buf, len));
                CHECK(!vlink_channel_send(hi, live, strlen(live)));
            }
        }
        if (arrived && !reply) {
            vlink_result r = vlink_channel_recv(pc, buf, sizeof buf, &len);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r) {
                reply = ms(); at_reply = received;
                CHECK(len == strlen(command) && !memcmp(buf, command, len));
            }
        }
        if (issued && ms() >= next_read && (received < sizeof bytes || !eof)) {
            vlink_result r = vlink_channel_recv(reader, buf, sizeof buf, &len);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r && window && len == strlen(live)) {
                CHECK(!update && !memcmp(buf, live, len));
                update = ms(); at_live = received;
            } else if (!r) {
                CHECK(received + len <= sizeof bytes && !memcmp(bytes+received, buf, len));
                if (!len) { CHECK(split && received == sizeof bytes); eof = 1; }
                received += len;
                if (window && received <= (COUNT-WINDOW)*CHUNK) {
                    unsigned char credit = (unsigned char)(received / CHUNK);
                    CHECK(!vlink_channel_send(pc, &credit, 1));
                }
                next_read = ms() + 1;
            }
        }
        if (arrived && !update && (split || received == sizeof bytes)) {
            vlink_result r = vlink_channel_recv(pi, buf, sizeof buf, &len);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r) {
                update = ms(); at_live = received;
                CHECK(len == strlen(live) && !memcmp(buf, live, len));
            }
        }
        if (reply && update && received == sizeof bytes && eof) {
            printf("{\"arrival\":%.3f,\"reply\":%.3f,\"live\":%.3f,\"beforeReply\":%zu,\"beforeLive\":%zu}\n",
                   arrived-issued, reply-issued, update-issued, at_reply, at_live);
            return 0;
        }
        const struct timespec pause = {0, 250000};
        nanosleep(&pause, NULL);
    }
    CHECK(0 && "latency fixture deadline");
}
