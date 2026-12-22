/* Only bootstrapping metadata goes over stdio. Transfer, restart request and
 * durable commit receipt use authenticated veryLink channels. */
#include <vlink/link.h>
#include <vlink/transfer.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", role, __LINE__, #x); exit(1); } } while (0)
enum { TOTAL = 262151, SAVED = 65539 };
static const char *role;
static vlink_node *node;
static vlink_session *incoming;
static unsigned accepts;
static unsigned char source[TOTAL], digest[32];

static void poll_once(void) { CHECK(!vlink_poll(node, 2)); }
static void accept_session(void *ctx, vlink_session *s) {
    (void)ctx;
    if (incoming) CHECK(!vlink_session_release(incoming));
    CHECK(!vlink_session_retain(s));
    incoming = s;
    accepts++;
    CHECK(!vlink_session_enable_messages(s));
}

static void send_msg(vlink_session *s, const void *buf, size_t len) {
    CHECK(!vlink_session_send_message_ex(s, VLINK_MSG_REQUEST, buf, len));
}

static void read_msg(vlink_session *s, void *buf, size_t len) {
    for (;;) {
        size_t got;
        vlink_result rc = vlink_session_recv_message_ex(s, NULL, buf, len, &got);
        if (rc == VLINK_E_WOULD_BLOCK) { poll_once(); continue; }
        CHECK(!rc && got == len);
        return;
    }
}

static void persist(FILE *f) {
    CHECK(!fflush(f) && !fsync(fileno(f)));
}

static vlink_prefix *prefix(const vlink_checkpoint *cp, FILE *file) {
    vlink_prefix *p = NULL;
    CHECK(!vlink_prefix_create(cp, TOTAL, digest, &p));
    CHECK(vlink_prefix_offset(p) == SAVED);
    for (size_t pos = 0; pos < SAVED;) {
        unsigned char buf[4096];
        size_t n = SAVED - pos < sizeof buf ? SAVED - pos : sizeof buf;
        if (file) CHECK(fread(buf, 1, n, file) == n);
        CHECK(!vlink_prefix_update(p, file ? buf : source + pos, n));
        pos += n;
    }
    return p;
}

static void receive_file(int resume) {
    vlink_node_set_accept(node, accept_session, NULL);
    if (!resume) {
        char *text = vlink_pairing_text(node, 60);
        CHECK(text);
        printf("%s %s\n", vlink_node_public_key(node), text);
        vlink_free(text);
        fflush(stdout);
        while (!accepts || vlink_session_get_state(incoming) != VLINK_OPEN) poll_once();
        send_msg(incoming, "pair", 4);
    } else {
        printf("%s %u\n", vlink_node_public_key(node), vlink_node_udp_port(node));
        fflush(stdout);
    }
    while (accepts < (resume ? 1u : 2u) || vlink_session_get_state(incoming) != VLINK_OPEN) poll_once();
    FILE *file = fopen("partial", resume ? "r+b" : "wb");
    CHECK(file);
    vlink_receiver *rx = NULL;
    vlink_checkpoint cp;
    if (resume) {
        FILE *record = fopen("saved", "rb");
        CHECK(record && fread(&cp, 1, sizeof cp, record) == sizeof cp && !fclose(record));
        vlink_prefix *p = prefix(&cp, file);
        vlink_result result = vlink_receiver_restore(incoming, p, &rx);
        vlink_prefix_release(p);
        if (!strcmp(role, "corrupt")) {
            CHECK(result == VLINK_E_INTEGRITY && !rx);
            CHECK(!fclose(file));
            send_msg(incoming, "fail", 4);
            char seen[4];
            read_msg(incoming, seen, sizeof seen);
            CHECK(!memcmp(seen, "seen", 4));
            return;
        }
        CHECK(!result);
        CHECK(!ftruncate(fileno(file), SAVED) && !fseek(file, SAVED, SEEK_SET));
        send_msg(incoming, &cp, sizeof cp);
    } else {
        CHECK(!vlink_receiver_create(incoming, TOTAL, digest, &rx));
        send_msg(incoming, "send", 4);
    }
    for (;;) {
        unsigned char buf[8192];
        size_t n, cap = sizeof buf;
        if (!resume && SAVED - vlink_receiver_bytes(rx) < cap) cap = SAVED - vlink_receiver_bytes(rx);
        vlink_result rc = vlink_receiver_read(rx, buf, cap, &n);
        if (rc == VLINK_E_WOULD_BLOCK) { poll_once(); continue; }
        CHECK(!rc);
        if (!n) break;
        CHECK(fwrite(buf, 1, n, file) == n);
        if (!resume && vlink_receiver_bytes(rx) == SAVED) {
            persist(file);
            CHECK(!vlink_receiver_checkpoint(rx, &cp));
            FILE *record = fopen("saved", "wb");
            CHECK(record && fwrite(&cp, 1, sizeof cp, record) == sizeof cp);
            persist(record);
            _exit(42); /* no SDK shutdown or final FIN */
        }
    }
    CHECK(resume && vlink_receiver_bytes(rx) == TOTAL);
    vlink_receiver_release(rx);
    persist(file);
    CHECK(!fclose(file) && !rename("partial", "complete"));
    send_msg(incoming, "done", 4);
    char ack[4];
    read_msg(incoming, ack, sizeof ack);
    CHECK(!memcmp(ack, "seen", 4));
}

static vlink_session *online(vlink_link *link, unsigned gen) {
    vlink_link_status st;
    do {
        poll_once();
        CHECK(!vlink_link_get(link, &st) && st.state != VLINK_LINK_STOPPED);
    } while (st.state != VLINK_LINK_ONLINE);
    CHECK(st.generation == gen && st.session && !vlink_session_enable_messages(st.session));
    CHECK(!vlink_session_retain(st.session));
    return st.session;
}

static void send_file(uint16_t port) {
    char id[65], text[1024], ack[4];
    CHECK(scanf("%64s %1023s", id, text) == 2);
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.transport = VLINK_TRANSPORT_UDP;
    d.pairing_text = text;
    vlink_session *pair = NULL;
    CHECK(!vlink_dial(node, &d, &pair) && !vlink_session_enable_messages(pair));
    CHECK(!vlink_session_retain(pair));
    while (vlink_session_get_state(pair) == VLINK_CONNECTING) poll_once();
    read_msg(pair, ack, sizeof ack);
    CHECK(!memcmp(ack, "pair", 4));
    vlink_session_close(pair);
    CHECK(!vlink_session_release(pair));
    vlink_policy_input policy = {.npaths = 1, .pin = -1, .prefer = {-1}, .current_primary = -1};
    policy.paths[0].kind = VLINK_PATH_TCP;
    policy.paths[0].used = 1;
    vlink_endpoint ep = {.family = VLINK_IPV6, .address = {[15] = 1}, .port = port};
    vlink_link *link = NULL;
    CHECK(!vlink_link_open(node, id, &policy, &ep, 8000, &link));
    vlink_session *s = online(link, 1);
    read_msg(s, ack, sizeof ack);
    CHECK(!memcmp(ack, "send", 4));
    vlink_transfer *tx = NULL;
    CHECK(!vlink_transfer_create(s, TOTAL, &tx));
    CHECK(!vlink_transfer_write(tx, source, SAVED + 4096));
    vlink_link_status st;
    do {
        poll_once();
        CHECK(!vlink_link_get(link, &st));
    } while (st.state == VLINK_LINK_ONLINE);
    CHECK(st.state == VLINK_LINK_RECOVERING && !st.session);
    CHECK(!vlink_session_release(s));
    vlink_transfer_progress progress;
    CHECK(!vlink_transfer_get_progress(tx, &progress) && progress.state == VLINK_TRANSFER_FAILED);
    CHECK(!vlink_transfer_release(tx));
    char next_id[65];
    unsigned udp;
    CHECK(scanf("%64s %u", next_id, &udp) == 2 && !strcmp(next_id, id) && udp && udp <= 65535);
    policy.paths[0].kind = VLINK_PATH_LAN;
    ep = (vlink_endpoint){.family = VLINK_IPV4, .address = {127,0,0,1}, .port = (uint16_t)udp};
    CHECK(!vlink_link_update(link, &policy, &ep));
    s = online(link, 2);
    if (!strcmp(role, "reject")) {
        read_msg(s, ack, sizeof ack);
        CHECK(!memcmp(ack, "fail", 4));
        send_msg(s, "seen", 4);
        for (int i = 0; i < 20; i++) poll_once();
        CHECK(!vlink_session_release(s));
        vlink_link_close(link);
        return;
    }
    vlink_checkpoint cp;
    read_msg(s, &cp, sizeof cp);
    vlink_prefix *p = prefix(&cp, NULL);
    CHECK(!vlink_transfer_restore(s, p, &tx));
    vlink_prefix_release(p);
    for (size_t pos = SAVED; pos < TOTAL;) {
        size_t n = vlink_transfer_space(tx);
        if (!n) { poll_once(); continue; }
        if (n > TOTAL - pos) n = TOTAL - pos;
        CHECK(!vlink_transfer_write(tx, source + pos, n));
        pos += n;
    }
    CHECK(!vlink_transfer_finish(tx));
    read_msg(s, ack, sizeof ack);
    CHECK(!memcmp(ack, "done", 4));
    do {
        poll_once();
        CHECK(!vlink_transfer_get_progress(tx, &progress) && progress.state != VLINK_TRANSFER_FAILED);
    } while (progress.state != VLINK_TRANSFER_DONE);
    CHECK(progress.total == TOTAL - SAVED && progress.acknowledged == TOTAL - SAVED);
    CHECK(!vlink_transfer_release(tx));
    send_msg(s, "seen", 4);
    for (int i = 0; i < 20; i++) poll_once();
    CHECK(!vlink_session_release(s));
    vlink_link_close(link);
    printf("IPv6 TCP -> IPv4 UDP: %d saved + %d resumed = %d verified\n", SAVED, TOTAL - SAVED, TOTAL);
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    role = argv[1];
    int sender = !strcmp(role, "send") || !strcmp(role, "reject");
    int resume = !strcmp(role, "resume") || !strcmp(role, "corrupt");
    CHECK(resume || argc == 3);
    uint16_t port = resume ? 0 : (uint16_t)atoi(argv[2]);
    alarm(20);
    for (unsigned i = 0; i < TOTAL; i++) source[i] = (unsigned char)(i * 37 + (i >> 8));
    CHECK(!vlink_transfer_digest(source, TOTAL, digest));
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.identity_home = sender ? "tx" : "rx";
    opts.config.bind_addr = sender ? "::" : resume ? "127.0.0.1" : "::1";
    if (!sender) opts.config.tcp_port = port;
    CHECK(!vlink_open(&opts, &node));
    if (sender) send_file(port);
    else receive_file(resume);
    if (incoming) CHECK(!vlink_session_release(incoming));
    vlink_node_close(node);
    return 0;
}
