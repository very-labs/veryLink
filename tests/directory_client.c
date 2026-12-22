#include <vlink/directory.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "directory test failed at %d\n", __LINE__); return 1; } } while (0)

/* Use the loopback daemon and synthetic client time to test exact deadlines. */
static int round_trip(vlink_node *node, vlink_directory *d, vlink_directory_command cmd,
                      vlink_directory_reply *reply) {
    CHECK(!vlink_directory_submit(d, &cmd, 1, 1000));
    CHECK(vlink_directory_submit(d, &cmd, 1, 1000) == VLINK_E_WOULD_BLOCK);
    for (int i = 0; i < 500; ++i) {
        CHECK(!vlink_poll(node, 5));
        vlink_result rc = vlink_directory_step_typed(d, 1, reply);
        if (rc == VLINK_E_WOULD_BLOCK) continue;
        CHECK(rc == VLINK_OK && reply->op == cmd.op);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    CHECK(argc == 6);
    vlink_options o = VLINK_OPTIONS_INIT;
    o.config.identity_home = argv[1];
    o.config.bind_addr = "127.0.0.1";
    vlink_node *node;
    CHECK(!vlink_open(&o, &node));
    vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
    dial.host = "127.0.0.1";
    dial.transport = VLINK_TRANSPORT_TCP;
    dial.tcp_port = (uint16_t)atoi(argv[2]);
    vlink_session *s;
    CHECK(!vlink_dial_peer(node, argv[3], &dial, &s));
    CHECK(!vlink_session_retain(s));
    for (int i = 0; i < 500 && vlink_session_get_state(s) == VLINK_CONNECTING; ++i)
        CHECK(!vlink_poll(node, 5));
    vlink_directory *d = NULL;
    CHECK(vlink_directory_open(s, argv[4], &d) == VLINK_E_IDENTITY && !d);
    CHECK(!vlink_directory_open(s, argv[3], &d));
    vlink_directory_reply r;
    vlink_directory_command c = {.op = VLINK_DIR_PUBLISH, .service = argv[5]};
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_OK && r.lease.ttl_s == 60);
    c.lease = r.lease;
    c.op = VLINK_DIR_RENEW;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_OK);
    c.op = VLINK_DIR_LIST;
    c.index = 1;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_OK);
    CHECK(!strcmp(r.service.name, argv[5]) && !strcmp(r.service.publisher, argv[4]));
    c.op = VLINK_DIR_STATUS;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_OK && r.remaining_ms);
    c.op = VLINK_DIR_GRANTS;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_END);
    c.op = VLINK_DIR_INVITE;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_OK);
    CHECK(strlen(r.invite.ticket) == 64 && r.invite.tcp_port == dial.tcp_port && r.invite.pairing[0]);
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_BUSY);
    c.op = VLINK_DIR_CANCEL;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_OK);
    c.op = VLINK_DIR_RESOLVE;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_DENIED);
    c.op = VLINK_DIR_WITHDRAW;
    CHECK(!round_trip(node, d, c, &r) && r.status == VLINK_DIR_OK);
    c.op = VLINK_DIR_LIST;
    CHECK(!vlink_directory_submit(d, &c, 2, 10));
    CHECK(vlink_directory_step_typed(d, 12, &r) == VLINK_E_TIMEOUT);
    CHECK(vlink_directory_submit(d, &c, 13, 10) == VLINK_E_TIMEOUT);
    vlink_directory_close(d);
    CHECK(vlink_session_get_state(s) == VLINK_OPEN);
    vlink_session_close(s);
    vlink_session_release(s);
    vlink_node_close(node);
    return 0;
}
