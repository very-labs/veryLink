/* Isolated gateway protocol test driver. Pairing secrets only travel on pipes. */
#define _POSIX_C_SOURCE 200809L
#include <vlink/vlink.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "peer failure at %d\n", __LINE__); return 1; } } while (0)

int main(int argc, char **argv) {
    CHECK(argc == 4);
    setbuf(stdout, NULL);
    setbuf(stdin, NULL);
    char buf[1200];
    vlink_options o = VLINK_OPTIONS_INIT;
    o.config.identity_home = argv[1];
    o.config.bind_addr = "127.0.0.1";
    vlink_node *node;
    CHECK(!vlink_open(&o, &node));
    puts(vlink_node_public_key(node));
    CHECK(fgets(buf, sizeof buf, stdin));
    buf[strcspn(buf, "\n")] = 0;
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = "127.0.0.1";
    d.tcp_port = (uint16_t)atoi(argv[2]);
    d.transport = VLINK_TRANSPORT_TCP;
    vlink_session *s;
    if (*buf) {
        d.pairing_text = buf;
        CHECK(!vlink_dial(node, &d, &s));
    } else CHECK(!vlink_dial_peer(node, argv[3], &d, &s));
    CHECK(!vlink_session_retain(s));
    CHECK(!vlink_session_enable_messages(s));
    for (int i = 0; i < 1000 && vlink_session_get_state(s) == VLINK_CONNECTING; ++i) CHECK(!vlink_poll(node, 4));
    vlink_peer peer;
    char id[65];
    CHECK(!vlink_session_peer(s, &peer) && !vlink_peer_device_id(&peer, id) && !strcmp(id, argv[3]));
    puts("READY");
    vlink_stream *stream = NULL;
    struct pollfd input = {0, POLLIN, 0};
    while (vlink_session_get_state(s) == VLINK_OPEN) {
        CHECK(!vlink_poll(node, 2));
        if (poll(&input, 1, 0) <= 0) continue;
        if (!fgets(buf, sizeof buf, stdin)) break;
        buf[strcspn(buf, "\n")] = 0;
        if (!strncmp(buf, "OPEN ", 5)) {
            stream = NULL;
            CHECK(!vlink_stream_open(s, buf + 5, &stream));
            for (int i = 0; i < 500 && !vlink_stream_ready(stream) && !vlink_stream_eof(stream); ++i)
                CHECK(!vlink_poll(node, 2));
            puts(vlink_stream_ready(stream) ? "OPEN" : "CLOSED");
        } else if (!strcmp(buf, "ECHO")) {
            CHECK(stream && !vlink_stream_write(stream, "test", 4));
            size_t got = 0;
            for (int i = 0; i < 500 && got < 4; ++i) {
                CHECK(!vlink_poll(node, 2));
                got += vlink_stream_read(stream, buf + got, 4 - got);
            }
            CHECK(got == 4 && !memcmp(buf, "test", 4));
            puts("ECHO");
        } else if (!strcmp(buf, "EOF")) {
            CHECK(stream);
            for (int i = 0; i < 500 && !vlink_stream_eof(stream); ++i) CHECK(!vlink_poll(node, 2));
            puts(vlink_stream_eof(stream) ? "EOF" : "LIVE");
            (void)vlink_stream_close(stream);
            stream = NULL;
        } else {
            CHECK(!vlink_session_send_message_ex(s, 0x66, buf, strlen(buf)));
            for (;;) {
                size_t len;
                uint8_t type;
                CHECK(!vlink_poll(node, 2));
                vlink_result rc = vlink_session_recv_message_ex(s, &type, buf, sizeof buf - 1, &len);
                if (rc == VLINK_E_WOULD_BLOCK) continue;
                CHECK(!rc && type == 0x67);
                buf[len] = 0;
                puts(buf);
                break;
            }
        }
    }
    vlink_session_close(s);
    vlink_session_release(s);
    vlink_node_close(node);
    return 0;
}
