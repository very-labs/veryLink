#include <vlink_apple/network.h>
#ifdef TEST_APPLE_SWITCH
#include <vlink_apple/stream.h>
#include <vlink/race.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define LIMIT dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)

static void accepted(void *ctx, vlink_session *s) {
    *(vlink_session **)ctx = s;
    CHECK(!vlink_session_enable_messages(s));
}

static void pump(vlink_node **nodes) {
    CHECK(!vlink_poll(nodes[0], 0) && !vlink_poll(nodes[1], 0));
    usleep(500);
}

#ifdef TEST_APPLE_SWITCH
static void count_events(void *ctx, const vlink_event *event) {
    if (event->type == VLINK_EVENT_CONNECTED) ++*(int *)ctx;
    CHECK(event->type != VLINK_EVENT_DISCONNECTED);
}

static void exchange(vlink_node **nodes, vlink_session **sessions, int path, int serial) {
    for (int k = 0; k < 2; k++) {
        vlink_path_snapshot before, after, peer, received;
        CHECK(!vlink_session_path_snapshot(sessions[k], path, &before) && before.active && before.validated);
        CHECK(!vlink_session_path_snapshot(sessions[1-k], path, &peer) && peer.validated);
        unsigned char data[521], copy[sizeof data];
        memset(data, k, sizeof data);
        memcpy(data, &serial, sizeof serial);
        CHECK(!vlink_session_send_message_ex(sessions[k], VLINK_MSG_INPUT, data, sizeof data));
        size_t size = 0;
        for (int t = 0; t < 2000; t++) {
            pump(nodes);
            vlink_result rc = vlink_session_recv_message_ex(sessions[1-k], NULL, copy, sizeof copy, &size);
            if (!rc) break;
            CHECK(rc == VLINK_E_WOULD_BLOCK);
        }
        CHECK(size == sizeof data && !memcmp(copy, data, size));
        CHECK(!vlink_session_path_snapshot(sessions[k], path, &after) && after.sent_packets > before.sent_packets);
        CHECK(!vlink_session_path_snapshot(sessions[1-k], path, &received) && received.received_packets > peer.received_packets);
    }
}

static void switch_paths(vlink_node **nodes, vlink_session **sessions, int rounds, nw_endpoint_t target,
                         nw_parameters_t params, dispatch_semaphore_t incoming, nw_connection_t *pending) {
    int opened[2] = {0};
    for (int k = 0; k < 2; k++) vlink_node_set_event_handler(nodes[k], count_events, &opened[k]);
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.transport = VLINK_TRANSPORT_UDP;
    d.host = "127.0.0.1";
    d.udp_port = vlink_node_udp_port(nodes[1]);
    char *text = vlink_pairing_text(nodes[1], 60);
    d.pairing_text = text;
    CHECK(text && !vlink_dial(nodes[0], &d, &sessions[0]));
    vlink_free(text);
    CHECK(!vlink_session_enable_messages(sessions[0]));
    for (int t = 0; t < 2000 && (!opened[0] || !opened[1]); t++) pump(nodes);
    CHECK(opened[0] == 1 && opened[1] == 1 && sessions[1]);
    vlink_session *original = sessions[1];
    for (int i = 0; i < rounds; i++) {
        nw_connection_t c = nw_connection_create(target, params);
        CHECK(c && !vlink_apple_network_attach(sessions[0], c));
        nw_release(c);
        CHECK(!dispatch_semaphore_wait(incoming, LIMIT));
        CHECK(!vlink_apple_network_attach(sessions[1], *pending));
        nw_release(*pending);
        CFReadStreamRef r[2];
        CFWriteStreamRef w[2];
        for (int k = 0; k < 2; k++) CFStreamCreateBoundPair(NULL, &r[k], &w[1-k], 97);
        for (int k = 0; k < 2; k++) {
            CHECK(r[k] && w[k] && CFReadStreamOpen(r[k]) && CFWriteStreamOpen(w[k]));
            CHECK(vlink_apple_stream_attach(sessions[k], r[k], w[k]) == VLINK_E_WOULD_BLOCK);
        }
        for (int phase = 0; phase < 2; phase++) {
            if (phase) {
                for (int k = 0; k < 2; k++) CHECK(!vlink_apple_stream_attach(sessions[k], r[k], w[k]));
                c = nw_connection_create(target, params);
                CHECK(c && vlink_apple_network_attach(sessions[0], c) == VLINK_E_WOULD_BLOCK);
                nw_release(c);
            }
            for (int t = 0; t < 2000 && (!vlink_session_path_validated(sessions[0], 1) ||
                                          !vlink_session_path_validated(sessions[1], 1)); t++) pump(nodes);
            for (int k = 0; k < 2; k++) {
                CHECK(vlink_session_path_count(sessions[k]) == 2);
                CHECK(!vlink_session_prefer_tcp(sessions[k], 1));
            }
            exchange(nodes, sessions, 1, i * 4 + phase * 2);
            vlink_session_drop_tcp(sessions[phase]);
            for (int t = 0; t < 2000 && vlink_session_path_validated(sessions[1-phase], 1); t++) pump(nodes);
            CHECK(!vlink_session_path_validated(sessions[1-phase], 1));
            exchange(nodes, sessions, 0, i * 4 + phase * 2 + 1);
            CHECK(opened[0] == 1 && opened[1] == 1 && original == sessions[1]);
        }
        for (int k = 0; k < 2; k++) {
            CHECK(CFReadStreamGetStatus(r[k]) == kCFStreamStatusClosed);
            CHECK(CFWriteStreamGetStatus(w[k]) == kCFStreamStatusClosed);
            CFRelease(r[k]);
            CFRelease(w[k]);
        }
    }
    for (int k = 0; k < 2; k++) vlink_node_set_event_handler(nodes[k], NULL, NULL);
}
#endif

int main(int argc, char **argv) {
    int rounds = argc > 1 ? atoi(argv[1]) : 8;
    int switching = 0;
#ifdef TEST_APPLE_SWITCH
    switching = argc == 3 && !strcmp(argv[2], "switch");
#endif
    CHECK(argc <= 2 || switching);
    CHECK(rounds > 0 && rounds <= 10000);
    vlink_node *nodes[2];
    char homes[2][40] = {"/tmp/vlink-nwa-XXXXXX", "/tmp/vlink-nwb-XXXXXX"};
    vlink_session *sessions[2] = {0};
    for (int k = 0; k < 2; k++) {
        vlink_options opts = VLINK_OPTIONS_INIT;
        opts.config.identity_home = mkdtemp(homes[k]);
        if (switching) opts.config.bind_addr = "127.0.0.1";
        CHECK(opts.config.identity_home && !(switching ? vlink_open : vlink_carrier_open)(&opts, &nodes[k]));
    }
    vlink_node_set_accept(nodes[1], accepted, &sessions[1]);
    nw_parameters_t params = vlink_apple_peer_parameters();
    CHECK(params && nw_parameters_get_include_peer_to_peer(params));
    nw_endpoint_t local = nw_endpoint_create_host("127.0.0.1", "0");
    nw_parameters_set_local_endpoint(params, local);
    nw_release(local);
    nw_listener_t listener = nw_listener_create(params);
    nw_release(params);
    CHECK(listener);
    dispatch_semaphore_t ready = dispatch_semaphore_create(0), incoming = dispatch_semaphore_create(0);
    dispatch_semaphore_t stopped = dispatch_semaphore_create(0);
    __block nw_connection_t pending = NULL;
    dispatch_queue_t queue = dispatch_queue_create("verylink.test", DISPATCH_QUEUE_SERIAL);
    nw_listener_set_queue(listener, queue);
    dispatch_release(queue);
    nw_listener_set_state_changed_handler(listener, ^(nw_listener_state_t state, nw_error_t error) {
        if (error) fprintf(stderr, "listener error %d\n", nw_error_get_error_code(error));
        if (state == nw_listener_state_ready) dispatch_semaphore_signal(ready);
        if (state == nw_listener_state_cancelled) dispatch_semaphore_signal(stopped);
    });
    nw_listener_set_new_connection_handler(listener, ^(nw_connection_t c) {
        nw_retain(c);
        pending = c;
        dispatch_semaphore_signal(incoming);
    });
    nw_listener_start(listener);
    CHECK(!dispatch_semaphore_wait(ready, LIMIT));
    char port[8];
    snprintf(port, sizeof port, "%u", nw_listener_get_port(listener));
    nw_endpoint_t target = nw_endpoint_create_host("127.0.0.1", port);
    params = nw_parameters_create_secure_udp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION);
    nw_connection_t datagram = nw_connection_create(target, params);
    CHECK(vlink_apple_network_accept(nodes[1], datagram) == VLINK_E_UNSUPPORTED);
    nw_release(datagram);
    nw_release(params);
    params = vlink_apple_peer_parameters();
#ifdef TEST_APPLE_SWITCH
    if (switching) switch_paths(nodes, sessions, rounds, target, params, incoming, &pending);
#endif
    for (int i = 0; !switching && i < rounds; i++) {
        sessions[1] = NULL;
        nw_connection_t c = nw_connection_create(target, params);
        CHECK(c);
        char *text = i ? NULL : vlink_pairing_text(nodes[1], 60);
        const char *id = i ? vlink_node_public_key(nodes[1]) : NULL;
        CHECK(vlink_apple_network_dial(nodes[0], c, "PT3-", NULL, &sessions[0]) == VLINK_E_INVALID_ARGUMENT);
        CHECK(!sessions[0] && !vlink_apple_network_dial(nodes[0], c, text, id, &sessions[0]));
        if (text) vlink_free(text);
        nw_release(c);
        CHECK(!vlink_session_enable_messages(sessions[0]));
        CHECK(!dispatch_semaphore_wait(incoming, LIMIT));
        CHECK(!vlink_apple_network_accept(nodes[1], pending));
        nw_release(pending);
        for (int t = 0; t < 3000 && (!sessions[1] || vlink_session_get_state(sessions[0]) != VLINK_OPEN ||
                                    vlink_session_get_state(sessions[1]) != VLINK_OPEN); t++) pump(nodes);
        CHECK(sessions[1]);
        for (int k = 0; k < 2; k++) {
            vlink_peer peer;
            char identity[65];
            CHECK(!vlink_session_peer(sessions[k], &peer) && !vlink_peer_device_id(&peer, identity));
            CHECK(!strcmp(identity, vlink_node_public_key(nodes[1-k])));
        }
        for (int k = 0; k < 2; k++) {
            CHECK(!vlink_node_watches(nodes[k], NULL, 0));
            unsigned char data[32771], copy[sizeof data];
            for (size_t j = 0; j < sizeof data; j++) data[j] = (unsigned char)(j * 13 + i + k);
            CHECK(!vlink_session_send_message_ex(sessions[k], VLINK_MSG_TEXT, data, sizeof data));
            size_t n = 0;
            for (int t = 0; t < 3000 && !n; t++) {
                pump(nodes);
                vlink_result rc = vlink_session_recv_message_ex(sessions[1-k], NULL, copy, sizeof copy, &n);
                CHECK(!rc || rc == VLINK_E_WOULD_BLOCK);
            }
            CHECK(n == sizeof data && !memcmp(data, copy, n));
        }
        CHECK(!vlink_session_retain(sessions[1]));
        vlink_session_close(sessions[0]);
        for (int t = 0; t < 3000 && vlink_session_get_state(sessions[1]) != VLINK_CLOSED; t++) pump(nodes);
        CHECK(vlink_session_get_state(sessions[1]) == VLINK_CLOSED);
        CHECK(!vlink_session_release(sessions[1]));
    }
    nw_listener_cancel(listener);
    CHECK(!dispatch_semaphore_wait(stopped, LIMIT));
    nw_release(listener);
    nw_release(target);
    nw_release(params);
    dispatch_release(ready);
    dispatch_release(incoming);
    dispatch_release(stopped);
    for (int k = 0; k < 2; k++) {
        vlink_node_close(nodes[k]);
        char path[64];
        snprintf(path, sizeof path, "%s/identity", homes[k]);
        unlink(path);
        snprintf(path, sizeof path, "%s/peers", homes[k]);
        unlink(path);
        rmdir(homes[k]);
    }
    printf("%d %s rounds passed\n", rounds, switching ? "UDP / Network.framework / CFStream" : "Network.framework TCP loopback");
    return 0;
}
