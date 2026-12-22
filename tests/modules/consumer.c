#if defined(TEST_apple_network)
#include <vlink_apple/network.h>
int main(void) {
    nw_parameters_t params = vlink_apple_peer_parameters();
    if (!params || !nw_parameters_get_include_peer_to_peer(params)) return 1;
    nw_release(params);
    vlink_session *session = NULL;
    return vlink_apple_network_accept(NULL, NULL) != VLINK_E_INVALID_ARGUMENT ||
           vlink_apple_network_attach(NULL, NULL) != VLINK_E_INVALID_ARGUMENT ||
           vlink_apple_network_dial(NULL, NULL, NULL, NULL, &session) != VLINK_E_INVALID_ARGUMENT;
}
#elif defined(TEST_apple_stream)
#include <vlink_apple/stream.h>
int main(void) {
    vlink_session *session = NULL;
    return vlink_apple_stream_accept(NULL, NULL, NULL) != VLINK_E_INVALID_ARGUMENT ||
           vlink_apple_stream_attach(NULL, NULL, NULL) != VLINK_E_INVALID_ARGUMENT ||
           vlink_apple_stream_dial(NULL, NULL, NULL, NULL, NULL, &session) != VLINK_E_INVALID_ARGUMENT;
}
#elif defined(TEST_selector)
#include <vlink/path/policy.h>
int main(void) {
    vlink_policy_input in = {.npaths = 1, .pin = -1, .prefer = {-1}, .current_primary = -1};
    in.paths[0].used = 1;
    vlink_path_race *race = vlink_path_race_open(&in, 500);
    vlink_path_action action;
    int ok = race && !vlink_path_race_step(race, 0, -1, 0, &action) && action.start == 0 &&
             vlink_path_race_step(race, 20, 0, 1, &action) == 1 && action.winner == 0;
    vlink_path_race_close(race);
    return !ok;
}
#elif defined(TEST_stun)
#include <vlink/path/stun.h>
int main(void) {
    uint8_t packet[64], id[VLINK_STUN_TXID] = {1};
    vlink_endpoint ep = {.family = VLINK_IPV6, .port = 3478}, got;
    ep.address[15] = 1;
    size_t n = vlink_stun_build_endpoint(packet, sizeof packet, id, &ep);
    if (n != 44 || vlink_stun_parse_endpoint(packet, n, id, &got) ||
        got.family != VLINK_IPV6 || got.address[15] != 1 || got.port != 3478) return 1;
    return vlink_stun_build_request(packet, sizeof packet, id) != 20;
}
#elif defined(TEST_punch)
#include <vlink/path/holepunch.h>
int main(void) {
    uint8_t id[VLINK_HP_ID] = {1};
    vlink_holepunch *h = vlink_hp_bind("::1", 0, id, 1);
    if (!h) return 1;
    vlink_endpoint from;
    int rc = vlink_hp_poll_endpoint(h, &from, NULL, NULL);
    vlink_hp_close(h);
    return rc != 0;
}
#elif defined(TEST_rendezvous_client)
#include <vlink/path/rendezvous.h>
int main(void) {
    vlink_endpoint ep = {.family = VLINK_IPV6, .address = {[15] = 1}, .port = 1};
    vlink_rv_client *c = vlink_rv_client_open_endpoint(&ep);
    if (!c) return 1;
    int ok = vlink_rv_client_port(c) && vlink_rv_client_fd(c) >= 0;
    vlink_rv_client_close(c);
    return !ok;
}
#elif defined(TEST_rendezvous) || defined(TEST_rendezvous_server)
#include <vlink/path/rendezvous.h>
int main(void) {
    if (vlink_rv_server_bind_role("::1", 0, (vlink_rv_role)0) ||
        vlink_rv_server_bind_role("::1", 0, (vlink_rv_role)3)) return 1;
    vlink_rv_server *s = vlink_rv_server_bind_role("::1", 0, VLINK_RV_COORDINATOR);
    if (!s) return 1;
    vlink_rv_server *r = vlink_rv_server_bind_role("::1", 0, VLINK_RV_RELAY);
    if (!r || vlink_rv_server_port(s) == vlink_rv_server_port(r)) return 1;
    vlink_rv_server_close(r);
    vlink_rv_server_close(s);
#ifdef TEST_rendezvous
    vlink_rv_client *c = vlink_rv_client_open(NULL);
    if (!c) return 1;
    vlink_rv_client_close(c);
#endif
    return 0;
}
#elif defined(TEST_full) || defined(TEST_terminal) || defined(TEST_gateway) || \
      defined(TEST_nearby) || defined(TEST_client) || defined(TEST_custom)
#if !defined(TEST_full) && !defined(VLINK_OMIT_TASKS) && !defined(VLINK_HAS_TASKS)
#error Missing role feature definitions
#endif
#include <vlink/vlink.h>
#include <vlink/carrier.h>
#include <vlink/link.h>
#if VLINK_VERSION_MAJOR != 1 || VLINK_VERSION_MINOR != 6 || VLINK_VERSION_PATCH != 0
#error SDK header does not match the 1.6.0 package
#endif
#ifdef VLINK_HAS_STUN
#include <vlink/path/stun.h>
#endif
#ifdef VLINK_HAS_PUNCH
#include <vlink/path/holepunch.h>
#endif
#ifdef VLINK_HAS_RENDEZVOUS_CLIENT
#include <vlink/path/rendezvous.h>
#endif
int main(void) {
    if (vlink_carrier_attach_fd(NULL, -1) != VLINK_E_INVALID_ARGUMENT ||
        vlink_carrier_attach_io(NULL, NULL) != VLINK_E_INVALID_ARGUMENT) return 1;
#ifdef VLINK_HAS_TASKS
    uint8_t digest[32];
    if (vlink_transfer_digest(NULL, 0, digest) || digest[0] != 0x0e) return 1;
#endif
#ifdef VLINK_HAS_STUN
    uint8_t packet[20], txid[VLINK_STUN_TXID] = {0};
    if (vlink_stun_build_request(packet, sizeof packet, txid) != sizeof packet) return 1;
#endif
#ifdef VLINK_HAS_PUNCH
    uint8_t id[VLINK_HP_ID] = {1};
    vlink_holepunch *hp = vlink_hp_open(0, id, 1);
    if (!hp) return 1;
    vlink_hp_close(hp);
#endif
#ifdef VLINK_HAS_RENDEZVOUS_CLIENT
    vlink_rv_client *rv = vlink_rv_client_open(NULL);
    if (!rv) return 1;
    vlink_rv_client_close(rv);
#endif
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.insecure_no_aead = 1;
    opts.config.bind_addr = "::1";
    vlink_node *n = NULL;
    if (vlink_open(&opts, &n)) return 1;
    if (vlink_carrier_accept_io(n, NULL) != VLINK_E_INVALID_ARGUMENT) return 1;
#ifndef VLINK_OMIT_FORWARD
    uint16_t port = 1;
    if (vlink_forward_listen_link(NULL, "::1", 0, "test", &port) != VLINK_E_INVALID_ARGUMENT || port) return 1;
    if (vlink_forward_revoke(n, "test") != VLINK_E_NOT_FOUND) return 1;
#endif
#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
    if (vlink_relay_try_udp(NULL, NULL, 1) != VLINK_E_INVALID_ARGUMENT) return 1;
#endif
#ifdef VLINK_HAS_PUNCH
    if (vlink_node_punch_take(n) != VLINK_E_CLOSED) return 1;
#endif
    vlink_link_status status;
    if (vlink_link_get(NULL, &status) != VLINK_E_INVALID_ARGUMENT) return 1;
    vlink_node_close(n);
    return 0;
}
#else
#error Choose a module
#endif
