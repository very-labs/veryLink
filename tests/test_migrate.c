#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "test.h"
#include "vlink/vlink.h"

void test_migrate(void);

typedef struct pair {
    vlink_node *a;
    vlink_node *b;
    vlink_session *sa;
    vlink_session *sb;
    char dir_a[32];
    char dir_b[32];
} pair;

static void on_accept(void *ctx, vlink_session *session) {
    *(vlink_session **)ctx = session;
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

static int open_pair(pair *p) {
    vlink_config cfg;
    char err[64];
    char *text;
    int i;

    memset(p, 0, sizeof *p);
    snprintf(p->dir_a, sizeof p->dir_a, "/tmp/vlink-ma-XXXXXX");
    snprintf(p->dir_b, sizeof p->dir_b, "/tmp/vlink-mb-XXXXXX");
    if (!mkdtemp(p->dir_a) || !mkdtemp(p->dir_b)) return 0;
    memset(&cfg, 0, sizeof cfg);
    cfg.bind_addr = "127.0.0.1";
    cfg.identity_home = p->dir_a;
    cfg.identity_name = "m-a";
    p->a = vlink_node_open(&cfg, err, sizeof err);
    cfg.identity_home = p->dir_b;
    cfg.identity_name = "m-b";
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
            vlink_session_get_state(p->sb) == VLINK_OPEN)
            return 1;
    }
    return 0;
}

/* T4-1 shape: switch paths in the middle of a bulk transfer; every byte
 * still arrives and the stream does not restart. */
static void test_switch_mid_transfer(void) {
    pair p;
    static uint8_t data[200000];
    static uint8_t out[200000];
    size_t got = 0;
    size_t i;
    unsigned port_a, port_b;
    uint64_t switch_at;

    CHECK(open_pair(&p) == 1);
    if (!p.a) return;
    port_a = (unsigned)atoi(vlink_local_port(p.a));
    port_b = (unsigned)atoi(vlink_local_port(p.b));
    CHECK(vlink_session_path_add(p.sb, "127.0.0.1", (uint16_t)port_a, 1) == 0);
    CHECK(vlink_session_path_add(p.sa, "127.0.0.1", (uint16_t)port_b, 1) == 0);
    CHECK(vlink_session_path_probe(p.sb, 1) == 0);
    for (i = 0; i < 2000 && !vlink_session_path_validated(p.sb, 1); i++) CHECK(pump(p.a, p.b, 1) == 0);
    CHECK_EQ_U64(vlink_session_path_validated(p.sb, 1), 1);

    for (i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 7 + 11);
    CHECK(vlink_session_send(p.sb, data, sizeof data) == NULL);

    /* Make progress on the first path, then move the transfer to the second. */
    switch_at = 0;
    for (i = 0; i < 20000 && got < sizeof data; i++) {
        size_t n;
        CHECK(pump(p.a, p.b, 1) == 0);
        n = vlink_session_recv(p.sa, out + got, sizeof data - got);
        got += n;
        if (switch_at == 0 && got > sizeof data / 4) {
            CHECK(vlink_session_path_use(p.sb, 1) == 0);
            switch_at = i;
        }
    }
    CHECK(switch_at > 0);
    CHECK_EQ_U64(got, sizeof data);
    CHECK(memcmp(data, out, sizeof data) == 0);

    /* Shadow metrics (M4 seam): the snapshot must explain the current path. */
    {
        char js[256];
        CHECK(vlink_session_shadow_json(p.sb, js, sizeof js) > 0);
        CHECK(strstr(js, "\"state\"") != NULL);
        CHECK(strstr(js, "\"reason\"") != NULL);
    }


    vlink_node_close(p.b);
    vlink_node_close(p.a);
    cleanup_dir(p.dir_a);
    cleanup_dir(p.dir_b);
}

/* Real UDP sockets on loopback. The phone still targets the same service,
 * but the server sees a different NAT source port after each route change. */
static int mapping(struct sockaddr_in *address) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    *address = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof *address;
    if (fd < 0 || bind(fd, (struct sockaddr *)address, len) || getsockname(fd, (struct sockaddr *)address, &len)) {
        if (fd >= 0) close(fd);
        return -1;
    }
    return fd;
}

static void forward_local(int rx, int tx, const struct sockaddr_in *dest) {
    uint8_t packet[2048];
    for (int i = 0; i < 32; ++i) {
        ssize_t n = recv(rx, packet, sizeof packet, MSG_DONTWAIT);
        if (n <= 0) break;
        CHECK(sendto(tx, packet, (size_t)n, 0, (const struct sockaddr *)dest, sizeof *dest) == n);
    }
}

static void test_route_rebinding(void) {
    pair p;
    CHECK(open_pair(&p));
    struct sockaddr_in front, wifi, cell;
    int local = mapping(&front), w = mapping(&wifi), m = mapping(&cell);
    CHECK(local >= 0 && w >= 0 && m >= 0 && wifi.sin_port != cell.sin_port);
    struct sockaddr_in server = front, client = front;
    server.sin_port = htons(vlink_node_udp_port(p.a));
    client.sin_port = htons(vlink_node_udp_port(p.b));
    vlink_dial_options opts = VLINK_DIAL_OPTIONS_INIT;
    opts.host = "127.0.0.1";
    opts.udp_port = ntohs(front.sin_port);
    opts.transport = VLINK_TRANSPORT_UDP;
    vlink_session *phone = NULL;
    p.sa = NULL;
    CHECK(!vlink_node_set_activity(p.b, VLINK_ACTIVITY_INTERACTIVE));
    CHECK(!vlink_dial_peer(p.b, vlink_node_public_key(p.a), &opts, &phone));
    vlink_session *original = NULL;
    for (int step = 0; step < 3; ++step) {
        int uplink = step == 1 ? m : w;
        if (step) {
            CHECK(!vlink_node_set_network(p.b, VLINK_NET_UNAVAILABLE));
            CHECK(!vlink_node_set_network(p.b, step == 1 ? VLINK_NET_METERED : 0));
        }
        uint8_t msg = (uint8_t)(step + 1), rx = 0, reply = 0;
        int sent = 0, echoed = 0, done = 0;
        for (int i = 0; i < 1000 && !done; ++i) {
            CHECK(!vlink_poll(p.b, 1));
            forward_local(local, uplink, &server);
            CHECK(!vlink_poll(p.a, 1));
            forward_local(uplink, local, &client);
            if (!sent && vlink_session_get_state(phone) == VLINK_OPEN) {
                CHECK(!vlink_session_send(phone, &msg, 1));
                sent = 1;
            }
            if (p.sa && !echoed && vlink_session_recv(p.sa, &rx, 1)) {
                CHECK(rx == msg && !vlink_session_send(p.sa, &rx, 1));
                echoed = 1;
            }
            if (echoed && vlink_session_recv(phone, &reply, 1)) done = 1;
        }
        CHECK(done && reply == msg);
        if (!step) original = p.sa;
        CHECK(original && p.sa == original && vlink_session_get_state(phone) == VLINK_OPEN);
    }
    close(local); close(w); close(m);
    vlink_node_close(p.b);
    vlink_node_close(p.a);
    cleanup_dir(p.dir_a);
    cleanup_dir(p.dir_b);
}

void test_migrate(void) { test_switch_mid_transfer(); test_route_rebinding(); }
