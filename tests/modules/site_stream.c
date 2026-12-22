/* Test only: copy stdin through an encrypted loopback session to stdout.
 * Never parse application records or execute their contents. */
#include <vlink/vlink.h>
#include <stdio.h>
#include <string.h>

static void accepted(void *ctx, vlink_session *s) { *(vlink_session **)ctx = s; }
static uint64_t tick(void *ctx) { return *(uint64_t *)ctx; }
int queue_latency(vlink_node *, vlink_node *, vlink_session *, vlink_session *, int);
int queue_mux(vlink_node *, vlink_node *, vlink_session *, vlink_session *, uint64_t *, int);

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "site stream: %s\n", #x); goto done; } } while (0)

/* Test framing only: the first byte selects a direction, not a remote method.
 * Synchronous fixture: one bounded JSON line in flight, no read-ahead. */
static int relay(vlink_node *a, vlink_node *b, vlink_session *tx, vlink_session *rx, uint64_t *now) {
    char line[16384], result[sizeof line];
    while (fgets(line, sizeof line, stdin)) {
        size_t n = strlen(line), got = 0;
        REQUIRE(n >= 3 && line[n-1] == '\n' && (line[0] == '>' || line[0] == '<'));
        vlink_session *src = line[0] == '>' ? tx : rx, *dst = src == tx ? rx : tx;
        REQUIRE(!vlink_session_send(src, line+1, n-1));
        for (int i = 0; i < 3000 && got < n-1; i++) {
            ++*now;
            REQUIRE(!vlink_poll(a, 0) && !vlink_poll(b, 0));
            REQUIRE(vlink_session_get_state(src) == VLINK_OPEN && vlink_session_get_state(dst) == VLINK_OPEN);
            got += vlink_session_recv(dst, result+got, n-1-got);
        }
        REQUIRE(got == n-1 && !memcmp(line+1, result, got));
        REQUIRE(fwrite(result, 1, got, stdout) == got && !fflush(stdout));
    }
    return ferror(stdin) ? 1 : 0;
done:
    return 1;
}

int main(int argc, char **argv) {
    vlink_node *a = NULL, *b = NULL;
    vlink_session *tx = NULL, *rx = NULL;
    vlink_options o = VLINK_OPTIONS_INIT;
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    uint64_t now = 1000;
    unsigned char input[4093], output[1543];
    size_t pending = 0;
    int finished = 0, rc = 1, blocked = 0;
    char *text = NULL;
    int rpc = argc == 4 && !strcmp(argv[3], "relay");
    int reconnect = argc == 4 && !strcmp(argv[3], "reconnect");
    int latency = argc == 4 && (!strcmp(argv[3], "shared") || !strcmp(argv[3], "split") || !strcmp(argv[3], "window"));
    int mux = argc == 4 && (!strcmp(argv[3], "credit") || !strcmp(argv[3], "native"));
    REQUIRE(argc == 3 || rpc || reconnect || latency || mux);
    if (!latency) {
        o.config.now_ms = tick;
        o.config.now_ctx = &now;
    }
    o.config.bind_addr = "127.0.0.1";
    o.config.identity_home = argv[1];
    REQUIRE(!vlink_open(&o, &a));
    o.config.identity_home = argv[2];
    REQUIRE(!vlink_open(&o, &b));
    vlink_node_set_accept(b, accepted, &rx);
    if (!reconnect) {
        text = vlink_pairing_text(b, 120);
        REQUIRE(text);
        d.pairing_text = text;
    }
    d.host = o.config.bind_addr;
    d.udp_port = vlink_node_udp_port(b);
    d.transport = VLINK_TRANSPORT_UDP;
    if (reconnect) REQUIRE(!vlink_dial_peer(a, vlink_node_public_key(b), &d, &tx));
    else REQUIRE(!vlink_dial(a, &d, &tx));
    for (; now < 121000; now++) {
        REQUIRE(!vlink_poll(a, 0) && !vlink_poll(b, 0));
        REQUIRE(vlink_session_get_state(tx) != VLINK_CLOSED);
        if (!rx || vlink_session_get_state(tx) != VLINK_OPEN || vlink_session_get_state(rx) != VLINK_OPEN) continue;
        if (!reconnect && (!vlink_session_paired(tx) || !vlink_session_paired(rx))) continue;
        if (mux) {
            rc = queue_mux(a, b, tx, rx, &now, !strcmp(argv[3], "credit"));
            break;
        }
        if (latency) {
            rc = queue_latency(a, b, tx, rx, !strcmp(argv[3], "split") ? 1 : !strcmp(argv[3], "window") ? 2 : 0);
            break;
        }
        if (rpc || reconnect) {
            vlink_peer peer;
            char id[65];
            REQUIRE(!vlink_session_peer(tx, &peer) && !vlink_peer_device_id(&peer, id));
            REQUIRE(!strcmp(id, vlink_node_public_key(b)));
            REQUIRE(!vlink_session_peer(rx, &peer) && !vlink_peer_device_id(&peer, id));
            REQUIRE(!strcmp(id, vlink_node_public_key(a)));
            rc = relay(a, b, tx, rx, &now);
            break;
        }
        if (!finished) {
            if (!pending) pending = fread(input, 1, sizeof input, stdin);
            REQUIRE(!ferror(stdin));
            const char *err = pending ? vlink_session_send(tx, input, pending) : vlink_session_finish(tx);
            if (!err) {
                finished = !pending;
                pending = 0;
            } else {
                REQUIRE(vlink_result_from_reason(err) == VLINK_E_WOULD_BLOCK);
                blocked++;
            }
        }
        /* Deliberately read slower than the writer; retry the same chunk on backpressure. */
        size_t n = vlink_session_recv(rx, output, sizeof output);
        if (n) REQUIRE(fwrite(output, 1, n, stdout) == n);
        if (finished && !n && vlink_session_eof(rx)) {
            REQUIRE(blocked > 0);
            REQUIRE(!fflush(stdout));
            rc = 0;
            break;
        }
    }
done:
    if (text) vlink_free(text);
    if (a) vlink_node_close(a);
    if (b) vlink_node_close(b);
    return rc;
}
