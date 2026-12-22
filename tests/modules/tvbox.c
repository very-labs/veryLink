/* Two private loopback nodes, one fixed HTTP origin. stdin controls the grant. */
#include <vlink/vlink.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s\n", __LINE__, #x); goto done; } } while (0)

static void accepted(void *ctx, vlink_session *s) { *(vlink_session **)ctx = s; }

int main(int argc, char **argv) {
    vlink_node *client = NULL, *server = NULL;
    vlink_session *a = NULL, *b = NULL;
    vlink_options opts = VLINK_OPTIONS_INIT;
    vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
    char *text = NULL;
    int rc = 1;
    uint16_t port = 0;
    CHECK(argc == 4);
    long origin = strtol(argv[3], NULL, 10);
    CHECK(origin > 0 && origin <= 65535);
    opts.config.bind_addr = "127.0.0.1";
    opts.config.identity_home = argv[1];
    CHECK(!vlink_open(&opts, &client));
    opts.config.identity_home = argv[2];
    CHECK(!vlink_open(&opts, &server));
    vlink_node_set_accept(server, accepted, &b);
    text = vlink_pairing_text(server, 60);
    dial.pairing_text = text;
    dial.transport = VLINK_TRANSPORT_UDP;
    dial.host = opts.config.bind_addr;
    dial.udp_port = vlink_node_udp_port(server);
    CHECK(text && !vlink_dial(client, &dial, &a));
    for (int i = 0; i < 2000 && (!b || !vlink_session_paired(a) || !vlink_session_paired(b)); i++) {
        CHECK(!vlink_poll(client, 1) && !vlink_poll(server, 1));
    }
    CHECK(b && vlink_session_paired(a) && vlink_session_paired(b));
    CHECK(!vlink_forward_add(server, "nastv", "127.0.0.1", (uint16_t)origin));
    CHECK(!vlink_forward_listen(client, a, "::1", 0, "nastv", &port) && port);
    printf("%u\n", port);
    fflush(stdout);
    for (;;) {
        CHECK(!vlink_poll(client, 0) && !vlink_poll(server, 0));
        CHECK(vlink_session_get_state(a) == VLINK_OPEN && vlink_session_get_state(b) == VLINK_OPEN);
        struct pollfd input = {STDIN_FILENO, POLLIN, 0};
        int n = poll(&input, 1, 1);
        CHECK(n >= 0);
        if (!n) continue;
        char cmd;
        if (read(STDIN_FILENO, &cmd, 1) != 1) break;
        if (cmd == '+') CHECK(!vlink_forward_allow(server, "nastv", vlink_node_public_key(client)));
        else if (cmd == '-') CHECK(!vlink_forward_revoke(server, "nastv"));
        else if (cmd == 'q') { rc = 0; break; }
        else goto done;
        puts("ok");
        fflush(stdout);
    }
done:
    if (text) vlink_free(text);
    if (client) vlink_node_close(client);
    if (server) vlink_node_close(server);
    return rc;
}
