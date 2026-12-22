/* Provision fresh identities on a trusted host. Never extend an existing trust store. */
#include <vlink/vlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "pair:%d: %s\n", __LINE__, #x); return 1; } } while (0)

static void accepted(void *ctx, vlink_session *s) {
    *(vlink_session **)ctx = s;
}

static int matches(vlink_session *s, vlink_node *expected) {
    vlink_peer peer;
    char id[65];
    return s && vlink_session_paired(s) && !vlink_session_peer(s, &peer) &&
           !vlink_peer_device_id(&peer, id) && !strcmp(id, vlink_node_public_key(expected));
}

static int pair(vlink_node *a, vlink_node *b, vlink_session **incoming) {
    *incoming = NULL;
    char *code = vlink_pairing_text(b, 60);
    CHECK(code);
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = "127.0.0.1";
    d.transport = VLINK_TRANSPORT_UDP;
    d.udp_port = vlink_node_udp_port(b);
    d.pairing_text = code;
    vlink_session *out = NULL;
    vlink_result result = vlink_dial(a, &d, &out);
    vlink_free(code);
    CHECK(result == VLINK_OK);
    for (int i = 0; i < 1000; i++) {
        CHECK(!vlink_poll(a, 1) && !vlink_poll(b, 1));
        if (matches(out, b) && matches(*incoming, a)) return 0;
    }
    fprintf(stderr, "pairing timeout\n");
    return 1;
}

int main(int argc, char **argv) {
#ifdef VLINK_PAIR_TEST_FIXTURE
    /* Also pair unauthorized test callers: failures must not depend on missing keys. */
    enum { N = 4, limit = 4, gateway = 0 };
#else
    enum { limit = 5 };
    int gateway = argc == 7 && !strcmp(argv[1], "--gateway");
    int N = gateway ? 5 : 2;
    if (gateway) { ++argv; --argc; }
    else if (argc != 3 || !strcmp(argv[1], "--gateway")) {
        fprintf(stderr, "usage: vlink_pair_local NEW_INGRESS_HOME NEW_NAS_HOME\n"
                        "   or: vlink_pair_local --gateway NAS RELAY CONSUMER ADMIN PUBLISHER\n");
        return 2;
    }
#endif
    CHECK(argc == N + 1);
#ifndef _WIN32
    umask(0077);
#endif
    vlink_node *nodes[limit] = {0};
    vlink_session *incoming[limit] = {0};
    for (int i = 0; i < N; i++) {
        CHECK(*argv[i+1] && strlen(argv[i+1]) < 512);
#ifdef _WIN32
        /* Inherit the private parent directory's Windows ACL. */
        CHECK(!_mkdir(argv[i+1]));
#else
        CHECK(!mkdir(argv[i+1], 0700));
#endif
        vlink_options opts = VLINK_OPTIONS_INIT;
        opts.config.bind_addr = "127.0.0.1";
        opts.config.identity_home = argv[i + 1];
        CHECK(!vlink_open(&opts, &nodes[i]));
        CHECK(vlink_node_public_key(nodes[i]));
        vlink_node_set_accept(nodes[i], accepted, &incoming[i]);
        /* Management and publication identities trust only the NAS. */
        for (int j = 0; j < i; j++) {
            if (gateway && i >= 3 && j != 0) continue;
            CHECK(!pair(nodes[j], nodes[i], &incoming[i]));
        }
    }
    for (int i = 0; i < N; i++) {
        puts(vlink_node_public_key(nodes[i]));
        vlink_node_close(nodes[i]);
    }
    return 0;
}
