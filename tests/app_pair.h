#ifndef TEST_APP_PAIR_H
#define TEST_APP_PAIR_H

/* Real endpoints, one owner, public entry points only. The same trace must
 * work without knowing whether the transport has a node or a shared ring. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <vlink_app_ipc.h>
#include <vlink/carrier.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
enum backend { DIRECT, SHARED, ENCRYPTED };
typedef struct test_end {
    vlink_app_session *app;
    vlink_node *node;
    vlink_session *core;
    vlink_app_options opt;
    uint32_t allow, calls;
    void (*probe)(void *);
    void *probe_ctx;
    char home[64], pin[65];
} test_end;

typedef struct test_pair {
    test_end end[2];
    vlink_app_budget pool;
    void *memory[2];
} test_pair;

static uint64_t test_now(void) {
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return 1000u * (uint64_t)ts.tv_sec + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint32_t test_allow(void *ctx, const vlink_app_peer_view *peer, const char *name, uint32_t requested) {
    test_end *e = ctx;
    CHECK(!strcmp(name, "contract/echo"));
    if (e->node) {
        CHECK(peer->evidence == VLINK_APP_DEVICE_PIN && !peer->local_principal);
        CHECK(peer->device_id && !strcmp(e->pin, peer->device_id));
    } else {
        char uid[16];
        snprintf(uid, sizeof uid, "%u", (unsigned)geteuid());
        CHECK(peer->evidence == VLINK_APP_LOCAL_UID && !peer->device_id);
        CHECK(peer->local_principal && !strcmp(uid, peer->local_principal));
    }
    ++e->calls;
    if (e->probe) e->probe(e->probe_ctx);
    return e->allow & requested;
}

static void test_accept(void *ctx, vlink_session *core) {
    test_end *e = ctx;
    CHECK(!e->app && !vlink_app_bind_core(core, &e->opt, &e->app));
    e->core = core;
}

static void pair_poll(test_pair *pair) {
    for (int i = 0; i < 2; ++i)
        if (pair->end[i].node) CHECK(!vlink_poll(pair->end[i].node, 0));
}

static void pair_open(test_pair *pair, enum backend mode) {
    memset(pair, 0, sizeof *pair);
    pair->pool.limit = 65536;
    test_end *p = pair->end;
    for (int i = 0; i < 2; ++i) {
        strcpy(p[i].home, "/tmp/vl-contract-XXXXXX");
        CHECK(mkdtemp(p[i].home));
        p[i].opt = (vlink_app_options)VLINK_APP_OPTIONS_INIT;
        p[i].opt.service = "contract/echo";
        p[i].opt.policy_ctx = &p[i];
        p[i].opt.allow = test_allow;
        p[i].opt.rx_bytes = 4096;
        p[i].opt.tx_bytes = 4096 + 64;
        p[i].opt.max_pending_frames = 4;
        p[i].opt.budget = &pair->pool;
        if (mode == SHARED) p[i].opt.required_features |= VLINK_APP_SHM;
        if (mode == ENCRYPTED) p[i].opt.optional_features = VLINK_APP_LATEST;
        p[i].allow = p[i].opt.required_features;
    }
    if (mode == ENCRYPTED) {
        int fd[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
        for (int i = 0; i < 2; ++i) {
            vlink_options o = VLINK_OPTIONS_INIT;
            o.config.identity_home = p[i].home;
            CHECK(!vlink_carrier_open(&o, &p[i].node));
            strcpy(p[1-i].pin, vlink_node_public_key(p[i].node));
            CHECK(!fcntl(fd[i], F_SETFL, O_NONBLOCK));
        }
        vlink_node_set_accept(p[1].node, test_accept, &p[1]);
        char *pairing = vlink_pairing_text(p[1].node, 60);
        CHECK(pairing && !vlink_carrier_accept_fd(p[1].node, fd[1]));
        CHECK(!vlink_carrier_dial_fd(p[0].node, fd[0], pairing, NULL, &p[0].core));
        vlink_free(pairing);
        close(fd[0]); close(fd[1]);
        CHECK(!vlink_app_bind_core(p[0].core, &p[0].opt, &p[0].app));
        uint64_t until = test_now() + 3000;
        while (!p[1].app) { CHECK(test_now() < until); pair_poll(pair); }
    } else {
        char path[96];
        vlink_ipc_server *server;
        vlink_ipc_conn *c[2];
        snprintf(path, sizeof path, "%s/socket", p[1].home);
        CHECK(!vlink_ipc_listen(path, VLINK_IPC_SAME_UID_ONLY, &server));
        CHECK(!vlink_ipc_connect(path, VLINK_IPC_SAME_UID_ONLY, 1000, &c[0]));
        CHECK(vlink_ipc_accept(server, 1000, &c[1]) == 1);
        vlink_ipc_server_close(server);
        vlink_shm_ring ring[2];
        if (mode == SHARED) {
            size_t bytes = vlink_shm_ring_required_bytes(8192);
            for (int i = 0; i < 2; ++i) {
                CHECK(!posix_memalign(&pair->memory[i], 128, bytes));
                CHECK(!vlink_shm_ring_init(&ring[i], pair->memory[i], bytes, 8192));
                CHECK(!vlink_app_ipc_prepare_ring(&ring[i]));
            }
        }
        for (int i = 0; i < 2; ++i) {
            if (mode == SHARED)
                CHECK(!vlink_app_bind_ipc_shm(c[i], &p[i].opt, &ring[i], &ring[1-i], &p[i].app));
            else CHECK(!vlink_app_bind_ipc(c[i], &p[i].opt, &p[i].app));
        }
    }
    CHECK(pair->pool.used && pair->pool.used <= pair->pool.limit);
}

static void pair_drop(test_pair *pair) {
    for (int i = 0; i < 2; ++i) {
        test_end *e = &pair->end[i];
        vlink_app_destroy(e->app);
        if (e->node) vlink_node_close(e->node);
        char path[96];
        snprintf(path, sizeof path, "%s/identity", e->home); unlink(path);
        snprintf(path, sizeof path, "%s/peers", e->home); unlink(path);
        CHECK(!rmdir(e->home));
    }
    free(pair->memory[0]); free(pair->memory[1]);
    CHECK(!pair->pool.used);
}
#endif
