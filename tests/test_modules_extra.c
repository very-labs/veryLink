#include "vlink_carrier_near.h"
#include "vlink_carrier_ops.h"
#include "vlink_cookie.h"
#include "vlink_ext.h"
#include "vlink_handoff.h"
#include "vlink_lan_group.h"
#include "vlink_local_ipc.h"
#include "vlink_ipc_outbox.h"
#include "vlink_media_strategy.h"
#include "vlink_mesh_ctrl.h"
#include "vlink_bbr.h"
#include "vlink_mesh_socks.h"
#include "vlink_multipath.h"
#include "vlink_shortcode.h"
#include "vlink_sync.h"
#include "vlink_udp_fwd.h"
#include "vlink_path_race.h"
#include "vlink_phys_if.h"
#include "vlink_rt_input.h"
#include "vlink/path/policy.h"
#include "vlink_relay/ctl.h"
#include "vlink_relay/endpoint_probe.h"
#include "vlink_relay/mesh.h"
#include "vlink_relay/probe.h"
#include "vlink_relay/punch.h"
#include "vlink_usb/usbmux.h"
#include "vlink_win_amds.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void test_phys_if_module(void) {
    CHECK(vlink_phys_is_virtual_name("lo0") == 1);
    CHECK(vlink_phys_is_virtual_name("utun4") == 1);
    CHECK(vlink_phys_is_virtual_name("tailscale0") == 1);
    CHECK(vlink_phys_is_virtual_name("docker0") == 1);
    CHECK(vlink_phys_is_virtual_name("awdl0") == 1);
    CHECK(vlink_phys_is_virtual_name("en0") == 0);
    CHECK(vlink_phys_is_virtual_name("usb0") == 0);
    CHECK(vlink_phys_is_virtual_name("bridge0") == 0);

    CHECK(vlink_phys_classify_name("en0") == VLINK_IF_ETHERNET);
    CHECK(vlink_phys_classify_name("wlan0") == VLINK_IF_WIFI);
    CHECK(vlink_phys_classify_name("usb0") == VLINK_IF_USB_NIC);
    CHECK(vlink_phys_classify_name("rndis0") == VLINK_IF_USB_NIC);
    CHECK(vlink_phys_classify_name("bridge0") == VLINK_IF_THUNDERBOLT);
    CHECK(vlink_phys_classify_name("pdp_ip0") == VLINK_IF_CELLULAR);

    vlink_phys_iface ifaces[VLINK_PHYS_MAX_IFACES];
    int n = vlink_phys_enumerate(ifaces, VLINK_PHYS_MAX_IFACES, 1);
    CHECK(n >= 0 && n <= VLINK_PHYS_MAX_IFACES);

    vlink_phys_iface lo = {.name = "lo0", .kind = VLINK_IF_UNKNOWN,
                           .addr = {.family = VLINK_IPV4, .port = 0, .address = {127, 0, 0, 1}}};
    uint16_t bound = 0;
    int fd = vlink_phys_bind_udp(&lo, 0, &bound);
    CHECK(fd >= 0 && bound > 0);
    close(fd);
    printf("[PASS] test_phys_if_module (found %d physical iface entries)\n", n);
}

static void test_usbmux_module(void) {
    uint8_t buf[1024];
    size_t n_list = vlink_usbmux_build_list_devices(buf, sizeof buf, 42u);
    CHECK(n_list > 16u);
    uint32_t hdr_len = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
                       ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
    uint32_t hdr_tag = (uint32_t)buf[12] | ((uint32_t)buf[13] << 8) |
                       ((uint32_t)buf[14] << 16) | ((uint32_t)buf[15] << 24);
    CHECK(hdr_len == (uint32_t)n_list);
    CHECK(hdr_tag == 42u);
    CHECK(strstr((const char *)(buf + 16), "<string>ListDevices</string>") != NULL);

    /* Port 18910 (0x49DE) -> network byte order 0xDE49 = 56905 */
    size_t n_conn = vlink_usbmux_build_connect(buf, sizeof buf, 7u, 12, 18910);
    CHECK(n_conn > 16u);
    CHECK(strstr((const char *)(buf + 16), "<key>DeviceID</key><integer>12</integer>") != NULL);
    CHECK(strstr((const char *)(buf + 16), "<key>PortNumber</key><integer>56905</integer>") != NULL);

    int res = -1;
    CHECK(vlink_usbmux_parse_result("<plist><dict><key>Number</key><integer>0</integer></dict></plist>", &res) == 0);
    CHECK(res == 0);
    CHECK(vlink_usbmux_parse_result("<plist><dict><key>Number</key><integer>3</integer></dict></plist>", &res) == 0);
    CHECK(res == 3);
    CHECK(vlink_usbmux_parse_result("<plist><dict></dict></plist>", &res) == -1);

    const char *sample_list =
        "<plist><dict><key>DeviceList</key><array>"
        "<dict><key>DeviceID</key><integer>3</integer><key>Properties</key><dict>"
        "<key>ConnectionType</key><string>USB</string>"
        "<key>SerialNumber</key><string>00008140-AAA111</string></dict></dict>"
        "<dict><key>DeviceID</key><integer>4</integer><key>Properties</key><dict>"
        "<key>ConnectionType</key><string>Network</string>"
        "<key>SerialNumber</key><string>00008140-WIFI222</string></dict></dict>"
        "</array></dict></plist>";
    vlink_usb_device devs[4];
    int usb_cnt = vlink_usbmux_parse_device_list(sample_list, devs, 4, 1);
    CHECK(usb_cnt == 1 && devs[0].device_id == 3 && strcmp(devs[0].serial, "00008140-AAA111") == 0 && devs[0].is_usb == 1);
    int all_cnt = vlink_usbmux_parse_device_list(sample_list, devs, 4, 0);
    CHECK(all_cnt == 2 && devs[1].device_id == 4 && devs[1].is_usb == 0);
    printf("[PASS] test_usbmux_module\n");
}

static void test_win_amds_module(void) {
    CHECK(vlink_amds_classify(0, 0, 0) == VLINK_AMDS_NOT_WINDOWS);
    CHECK(vlink_amds_classify(1, 0, 0) == VLINK_AMDS_NEED_INSTALL);
    CHECK(vlink_amds_classify(1, 1, 0) == VLINK_AMDS_NEED_START);
    CHECK(vlink_amds_classify(1, 1, 1) == VLINK_AMDS_READY);
    CHECK(strlen(vlink_amds_stage_hint(VLINK_AMDS_NEED_INSTALL)) > 10);

    vlink_amds_status st = vlink_win_amds_query();
#ifndef _WIN32
    CHECK(st.stage == VLINK_AMDS_NOT_WINDOWS);
    CHECK(vlink_win_amds_start_elevated() == -1);
#else
    CHECK(st.stage >= VLINK_AMDS_READY && st.stage <= VLINK_AMDS_NOT_WINDOWS);
#endif
    printf("[PASS] test_win_amds_module\n");
}

static void test_relay_probe_module(void) {
    uint8_t noise_pkt[32] = {0x01, 0x02, 0x03, 0x04};
    CHECK(vlink_relay_probe_is_packet(noise_pkt, sizeof noise_pkt) == 0);

    uint8_t txid[12] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0xaa, 0xbb};
    uint8_t wrong_txid[12] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    uint8_t req_buf[64], resp_buf[64];

    /* Build & parse REQ */
    size_t req_n = vlink_relay_probe_build_req(req_buf, sizeof req_buf, txid, 123456789ull, 0x0003u);
    CHECK(req_n == 28u);
    CHECK(vlink_relay_probe_is_packet(req_buf, req_n) == 1);
    vlink_rprobe_req parsed_req;
    CHECK(vlink_relay_probe_parse_req(req_buf, req_n, &parsed_req) == 0);
    CHECK(parsed_req.flags == 0x0003u && parsed_req.client_ts_ms == 123456789ull);
    CHECK(memcmp(parsed_req.txid, txid, 12) == 0);

    /* IPv4 RESP round-trip */
    vlink_endpoint obs4 = {.family = VLINK_IPV4, .port = 51820, .address = {114, 84, 125, 42}};
    size_t resp4_n = vlink_relay_probe_build_resp(resp_buf, sizeof resp_buf, &parsed_req, &obs4, 25, 3);
    CHECK(resp4_n == 38u);
    vlink_rprobe_resp parsed_resp;
    CHECK(vlink_relay_probe_parse_resp(resp_buf, resp4_n, wrong_txid, &parsed_resp) == -1);
    CHECK(vlink_relay_probe_parse_resp(resp_buf, resp4_n, txid, &parsed_resp) == 0);
    CHECK(parsed_resp.observed.family == VLINK_IPV4 && parsed_resp.observed.port == 51820);
    CHECK(parsed_resp.load_pct == 25 && parsed_resp.queue_depth == 3 && parsed_resp.fake_ip == 0);

    /* IPv6 RESP round-trip + Fake-IP rejection */
    vlink_endpoint obs6 = {.family = VLINK_IPV6, .port = 60001,
                           .address = {0x24, 0x0e, 0x03, 0x8b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}};
    size_t resp6_n = vlink_relay_probe_build_resp(resp_buf, sizeof resp_buf, &parsed_req, &obs6, 10, 0);
    CHECK(resp6_n == 50u);
    CHECK(vlink_relay_probe_parse_resp(resp_buf, resp6_n, txid, &parsed_resp) == 0);
    CHECK(parsed_resp.observed.family == VLINK_IPV6 && parsed_resp.observed.port == 60001 && parsed_resp.fake_ip == 0);

    vlink_endpoint fake = {.family = VLINK_IPV4, .port = 1234, .address = {198, 18, 0, 9}};
    size_t rf_n = vlink_relay_probe_build_resp(resp_buf, sizeof resp_buf, &parsed_req, &fake, 0, 0);
    CHECK(vlink_relay_probe_parse_resp(resp_buf, rf_n, txid, &parsed_resp) == 0 && parsed_resp.fake_ip == 1);

    /* Relay selection scoring: LA (136ms, load 10%) beats overloaded relay (130ms, load 80%, q=10) */
    uint32_t s_la = vlink_relay_probe_score(136, 10, 0, 0);
    uint32_t s_busy = vlink_relay_probe_score(130, 80, 10, 0);
    uint32_t s_fake = vlink_relay_probe_score(10, 0, 0, 1);
    CHECK(s_la < s_busy && s_fake == UINT32_MAX);
    printf("[PASS] test_relay_probe_module\n");
}

static void test_relay_punch_module(void) {
    uint8_t buf[256];
    vlink_rpunch_msg offer;
    memset(&offer, 0, sizeof offer);
    offer.type = VLINK_RPUNCH_OFFER;
    offer.session_tag = 0x1122334455667788ull;
    offer.cand_count = 3;
    /* Candidate 0: Fake-IP -> must be filtered out automatically */
    offer.cands[0].kind = VLINK_PATH_PUNCH;
    offer.cands[0].endpoint = (vlink_endpoint){.family = VLINK_IPV4, .port = 40000, .address = {198, 18, 0, 2}};
    /* Candidate 1: Valid IPv4 */
    offer.cands[1].kind = VLINK_PATH_PUNCH;
    offer.cands[1].endpoint = (vlink_endpoint){.family = VLINK_IPV4, .port = 41641, .address = {114, 84, 125, 42}};
    /* Candidate 2: Valid IPv6 */
    offer.cands[2].kind = VLINK_PATH_IPV6;
    offer.cands[2].endpoint = (vlink_endpoint){
        .family = VLINK_IPV6, .port = 41642,
        .address = {0x24, 0x0e, 0x03, 0x8b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
    };

    size_t n = vlink_rpunch_build(buf, sizeof buf, &offer);
    CHECK(n > 16u && vlink_rpunch_is_packet(buf, n) == 1);
    vlink_rpunch_msg parsed;
    CHECK(vlink_rpunch_parse(buf, n, &parsed) == 0);
    CHECK(parsed.type == VLINK_RPUNCH_OFFER && parsed.session_tag == 0x1122334455667788ull);
    CHECK(parsed.cand_count == 2);
    CHECK(parsed.cands[0].endpoint.family == VLINK_IPV4 && parsed.cands[0].endpoint.port == 41641);
    CHECK(parsed.cands[1].endpoint.family == VLINK_IPV6 && parsed.cands[1].endpoint.port == 41642);

    /* SYNC frame round-trip */
    vlink_rpunch_msg sync = parsed;
    sync.type = VLINK_RPUNCH_SYNC;
    sync.start_after_ms = 120;
    sync.window_ms = 5000;
    size_t sn = vlink_rpunch_build(buf, sizeof buf, &sync);
    CHECK(sn > 20u && vlink_rpunch_parse(buf, sn, &parsed) == 0);
    CHECK(parsed.type == VLINK_RPUNCH_SYNC && parsed.start_after_ms == 120 && parsed.window_ms == 5000 && parsed.cand_count == 2);

    /* STANDBY + RESUME frame round-trip + state machine coupled with vlink_direct_upgrade */
    vlink_rpunch_msg sb = {.type = VLINK_RPUNCH_STANDBY, .session_tag = 42, .keepalive_sec = 30};
    size_t sbn = vlink_rpunch_build(buf, sizeof buf, &sb);
    CHECK(sbn == 18u && vlink_rpunch_parse(buf, sbn, &parsed) == 0 && parsed.keepalive_sec == 30);

    vlink_rpunch_msg rs = {.type = VLINK_RPUNCH_RESUME, .session_tag = 42};
    size_t rsn = vlink_rpunch_build(buf, sizeof buf, &rs);
    CHECK(rsn == 16u && vlink_rpunch_parse(buf, rsn, &parsed) == 0 && parsed.type == VLINK_RPUNCH_RESUME);

    vlink_direct_upgrade up;
    vlink_direct_upgrade_init(&up, 0, 60000);
    vlink_relay_standby relay;
    vlink_relay_standby_init(&relay, 1000, 90000);
    CHECK(vlink_direct_upgrade_start(&up, 1000) == 0);
    CHECK(vlink_direct_upgrade_on_direct_ready(&up, 1) == 0);
    vlink_relay_standby_enter(&relay, 5000, 30);
    CHECK(relay.state == VLINK_RSTATE_STANDBY && relay.standby_transitions == 1);
    vlink_relay_standby_keepalive(&relay, 35000);
    CHECK(vlink_relay_standby_step(&relay, 80000) == VLINK_RSTATE_STANDBY);
    /* Direct path drops -> instant resume to relay */
    CHECK(vlink_relay_standby_resume(&relay, 85000) == 0);
    CHECK(relay.state == VLINK_RSTATE_ACTIVE && relay.resume_transitions == 1);
    /* Idle beyond expiry -> expired; resume must fail (-1) */
    CHECK(vlink_relay_standby_step(&relay, 180000) == VLINK_RSTATE_EXPIRED);
    CHECK(vlink_relay_standby_resume(&relay, 181000) == -1);
    printf("[PASS] test_relay_punch_module\n");
}

static void test_relay_ctl_module(void) {
    uint8_t buf[64];
    /* 1. BACKPRESSURE round-trip + effective bps cap */
    vlink_rctl_backpressure bp = {.session_tag = 0xfeedfacecafebeefull,
                                  .suggested_bps = 1800000u, .queue_pct = 90, .reason_code = 1};
    size_t n = vlink_rctl_build_backpressure(buf, sizeof buf, &bp);
    CHECK(n == 26u && vlink_rctl_is_packet(buf, n) == 1);
    vlink_rctl_backpressure bp_out;
    CHECK(vlink_rctl_parse_backpressure(buf, n, &bp_out) == 0);
    CHECK(bp_out.session_tag == bp.session_tag && bp_out.suggested_bps == 1800000u && bp_out.queue_pct == 90);
    CHECK(vlink_rctl_effective_bps(vlink_relay_ramp_bps(4000, 0), bp_out.suggested_bps) == 1800000u);
    CHECK(vlink_rctl_effective_bps(0, 1800000u) == 1800000u);

    /* 2. REVOKE round-trip + all-zero key rejection */
    vlink_rctl_revoke rv;
    memset(&rv, 0, sizeof rv);
    rv.session_tag = 99;
    CHECK(vlink_rctl_build_revoke(buf, sizeof buf, &rv) == 0); /* all-zero rejected */
    for (int i = 0; i < 32; ++i) rv.device_pub[i] = (uint8_t)(i + 1);
    size_t rn = vlink_rctl_build_revoke(buf, sizeof buf, &rv);
    CHECK(rn == 48u);
    vlink_rctl_revoke rv_out;
    CHECK(vlink_rctl_parse_revoke(buf, rn, &rv_out) == 0);
    CHECK(rv_out.session_tag == 99 && memcmp(rv_out.device_pub, rv.device_pub, 32) == 0);

    /* 3. Dual-relay hot failover pool (Primary Low-Jitter Relay vs EdgeRelay-B Dual-Stack) with hysteresis */
    vlink_relay_pool pool;
    vlink_relay_pool_init(&pool, 30000);
    int la = vlink_relay_pool_add(&pool, "relay-primary");
    int relay_b = vlink_relay_pool_add(&pool, "relay-secondary");
    CHECK(la == 0 && relay_b == 1);

    vlink_relay_pool_update(&pool, la, 136, 10, 0, 10, 0, 1000);
    vlink_relay_pool_update(&pool, relay_b, 155, 15, 0, 15, 0, 1000);
    CHECK(vlink_relay_pool_pick(&pool, 1000) == la);

    /* Minor EdgeRelay-B improvement (<20 pts) must NOT flap away from LA */
    vlink_relay_pool_update(&pool, relay_b, 130, 10, 0, 10, 0, 2000);
    CHECK(vlink_relay_pool_pick(&pool, 2000) == la && pool.switch_count == 0);

    /* LA congested (>85% queue) -> instant failover to EdgeRelay-B */
    vlink_relay_pool_update(&pool, la, 136, 20, 2, 92, 0, 3000);
    CHECK(vlink_relay_pool_pick(&pool, 3000) == relay_b && pool.switch_count == 1);

    /* EdgeRelay-B goes down -> instant fallback to LA once LA clears queue */
    vlink_relay_pool_update(&pool, la, 136, 10, 0, 10, 0, 4000);
    vlink_relay_pool_mark_down(&pool, relay_b);
    CHECK(vlink_relay_pool_pick(&pool, 4000) == la && pool.switch_count == 2);

    /* Both stale (>30s) -> returns -1 */
    CHECK(vlink_relay_pool_pick(&pool, 40000) == -1);
    printf("[PASS] test_relay_ctl_module\n");
}

static void test_relay_mesh_module(void) {
    uint8_t self_id[32], nas_id[32], relay_b_id[32];
    memset(self_id, 0x11, 32);
    memset(nas_id, 0x22, 32);
    memset(relay_b_id, 0x33, 32);

    vlink_mesh_table tbl;
    vlink_mesh_init(&tbl, self_id);

    /* Advertise broad *.vlink via mesh hop (hop=1, metric=1150) + specific *.edge.vlink (local hop=0, metric=10) + exact reg.vlink (NAS hop=0, metric=20) */
    CHECK(vlink_mesh_advertise(&tbl, "*.vlink", 10, relay_b_id, 1, 1150, 1000, 60000) == 0);
    CHECK(vlink_mesh_advertise(&tbl, "*.edge.vlink", 20, relay_b_id, 0, 10, 1000, 60000) == 0);
    CHECK(vlink_mesh_advertise(&tbl, "reg.vlink", 30, nas_id, 0, 20, 1000, 60000) == 0);
    CHECK(vlink_mesh_advertise(&tbl, "home/*", 30, nas_id, 0, 20, 1000, 60000) == 0);

    /* Loop & max-hop guards */
    CHECK(vlink_mesh_advertise(&tbl, "loop.vlink", 99, self_id, 1, 100, 1000, 60000) == -1);
    CHECK(vlink_mesh_advertise(&tbl, "far.vlink", 99, relay_b_id, VLINK_MESH_MAX_HOPS, 100, 1000, 60000) == -1);

    /* Lookup priority: Exact > Longest wildcard > Broad wildcard */
    vlink_mesh_route hit;
    CHECK(vlink_mesh_lookup(&tbl, "reg.vlink", 2000, &hit) == 0 && hit.next_hop_id == 30);
    CHECK(vlink_mesh_lookup(&tbl, "hub.edge.vlink", 2000, &hit) == 0 && hit.next_hop_id == 20);
    CHECK(vlink_mesh_lookup(&tbl, "media-app.vlink", 2000, &hit) == 0 && hit.next_hop_id == 10);
    CHECK(vlink_mesh_lookup(&tbl, "home/media/stream", 2000, &hit) == 0 && hit.next_hop_id == 30);

    /* Disconnect hop 30 -> reg.vlink falls back to *.vlink (hop 10), home/media/stream misses */
    CHECK(vlink_mesh_withdraw_hop(&tbl, 30) == 2);
    CHECK(vlink_mesh_lookup(&tbl, "reg.vlink", 3000, &hit) == 0 && hit.next_hop_id == 10);
    CHECK(vlink_mesh_lookup(&tbl, "home/media/stream", 3000, &hit) == -1);

    /* Lease expiry pruning */
    CHECK(vlink_mesh_prune(&tbl, 65000) == 2);
    CHECK(vlink_mesh_lookup(&tbl, "hub.edge.vlink", 65000, &hit) == -1);

    /* Wire codec round-trip */
    vlink_mesh_wire_msg w = {.type = VLINK_MESH_ADV, .hops = 1, .metric = 1136, .ttl_ms = 60000};
    memcpy(w.origin_id, nas_id, 32);
    snprintf(w.pattern, sizeof w.pattern, "*.edge.vlink");
    uint8_t buf[128];
    size_t wn = vlink_mesh_build(buf, sizeof buf, &w);
    CHECK(wn == 48u + strlen("*.edge.vlink") && vlink_mesh_is_packet(buf, wn) == 1);
    vlink_mesh_wire_msg w_out;
    CHECK(vlink_mesh_parse(buf, wn, &w_out) == 0);
    CHECK(w_out.type == VLINK_MESH_ADV && w_out.hops == 1 && w_out.metric == 1136 &&
          strcmp(w_out.pattern, "*.edge.vlink") == 0);
    printf("[PASS] test_relay_mesh_module\n");
}

static int dummy_ext_cb(void *ctx, uint8_t msg_type, const uint8_t *payload, size_t len) {
    int *sum = (int *)ctx;
    *sum += (int)msg_type + (int)len + (len ? (int)payload[0] : 0);
    return 42;
}

static void test_ext_registry_module(void) {
    vlink_ext_registry reg;
    vlink_ext_registry_init(&reg);
    int acc = 0;

    /* System reserved types (0x31, 0x32, 0x42, 0x43, 0x50..0x56) MUST be rejected */
    CHECK(vlink_ext_is_reserved_type(0x31) == 1);
    CHECK(vlink_ext_is_reserved_type(0x32) == 1);
    CHECK(vlink_ext_is_reserved_type(0x42) == 1);
    CHECK(vlink_ext_is_reserved_type(0x43) == 1);
    CHECK(vlink_ext_is_reserved_type(0x55) == 1);
    CHECK(vlink_ext_register(&reg, "bad-probe", 1u << 0, 0x30, 0x32, dummy_ext_cb, &acc) == -1);
    CHECK(vlink_ext_register(&reg, "bad-relay", 1u << 0, 0x40, 0x44, dummy_ext_cb, &acc) == -1);
    CHECK(vlink_ext_register(&reg, "bad-chan", 1u << 0, 0x50, 0x52, dummy_ext_cb, &acc) == -1);

    /* Valid custom sub-protocol registration & overlap rejection */
    CHECK(vlink_ext_register(&reg, "statesync.patch", 1u << 0, 0x80, 0x8f, dummy_ext_cb, &acc) == 0);
    CHECK(vlink_ext_register(&reg, "overlap", 1u << 1, 0x88, 0x90, dummy_ext_cb, &acc) == -1);
    CHECK(vlink_ext_register(&reg, "dup-cap", 1u << 0, 0x90, 0x9f, dummy_ext_cb, &acc) == -1);
    CHECK(vlink_ext_register(&reg, "media-app.batch", 1u << 1, 0x90, 0x9f, dummy_ext_cb, &acc) == 0);

    /* Capability gating on dispatch */
    uint32_t active = vlink_ext_negotiate(&reg, 1u << 0);
    CHECK(active == (1u << 0));
    const uint8_t payload[2] = {7, 9};
    CHECK(vlink_ext_dispatch(&reg, active, 0x81, payload, 2) == 42);
    CHECK(acc == 0x81 + 2 + 7);
    CHECK(vlink_ext_dispatch(&reg, active, 0x91, payload, 2) == -1); /* 1<<1 not negotiated */

    /* TLV encode/decode round-trip */
    uint8_t tlv[64];
    size_t woff = 0, roff = 0;
    CHECK(vlink_ext_tlv_write(tlv, sizeof tlv, &woff, 0x0102, "zstd", 4) == 0);
    CHECK(vlink_ext_tlv_write(tlv, sizeof tlv, &woff, 0x0103, "v2", 2) == 0);
    uint16_t tag = 0, vlen = 0;
    const uint8_t *val = NULL;
    CHECK(vlink_ext_tlv_read(tlv, woff, &roff, &tag, &val, &vlen) == 0 && tag == 0x0102 && vlen == 4 && memcmp(val, "zstd", 4) == 0);
    CHECK(vlink_ext_tlv_read(tlv, woff, &roff, &tag, &val, &vlen) == 0 && tag == 0x0103 && vlen == 2 && memcmp(val, "v2", 2) == 0);
    CHECK(vlink_ext_tlv_read(tlv, woff, &roff, &tag, &val, &vlen) == -1);
    CHECK(vlink_ext_unregister(&reg, "statesync.patch") == 0);
    printf("[PASS] test_ext_registry_module\n");
}

static void test_path_race_module(void) {
    vlink_path_race r;
    vlink_path_race_init(&r);
    CHECK(vlink_path_race_add(&r, 1, VLINK_TIER_LAN) == 0);
    CHECK(vlink_path_race_add(&r, 2, VLINK_TIER_DIRECT) == 0);
    CHECK(vlink_path_race_add(&r, 3, VLINK_TIER_PRIMARY_RELAY) == 0);
    CHECK(vlink_path_race_add(&r, 4, VLINK_TIER_BULK_RELAY) == 0);

    /* Fast first-wave on cellular must skip LAN and dial primary relay + direct first */
    uint32_t wave[4] = {0};
    size_t wn = vlink_path_race_first_wave(&r, 0, wave, 4);
    CHECK(wn == 3 && wave[0] == 3 && wave[1] == 2 && wave[2] == 4);

    /* Active on primary relay (id=3) at t=1000 */
    vlink_path_race_set_active(&r, 3, 1000);
    CHECK(vlink_path_race_record_probe(&r, 3, 1, 136, 0, 2000) == 0);
    CHECK(vlink_path_race_record_probe(&r, 4, 1, 60, 0, 2000) == 0);

    /* Direct IPv6 (id=2) wins once -> must NOT promote yet (requires 2 consecutive wins + cooldown!) */
    uint32_t tgt = 0;
    CHECK(vlink_path_race_record_probe(&r, 2, 1, 35, 0, 17000) == 0);
    CHECK(vlink_path_race_evaluate(&r, 17000, 0, &tgt) == VLINK_PROMOTE_NONE);

    /* Direct IPv6 wins 2nd consecutive probe after 15s cooldown -> Make-Before-Break promotion! */
    CHECK(vlink_path_race_record_probe(&r, 2, 1, 32, 0, 18000) == 0);
    CHECK(vlink_path_race_evaluate(&r, 18000, 0, &tgt) == VLINK_PROMOTE_SWITCH_PRIMARY && tgt == 2);

    /* Bulk demand >= 2 streams -> activate EdgeRelay-B bulk relay (id=4); 60s idle -> sleep */
    CHECK(vlink_path_race_record_probe(&r, 4, 1, 58, 0, 19500) == 0);
    CHECK(vlink_path_race_evaluate(&r, 20000, 4, &tgt) == VLINK_PROMOTE_ACTIVATE_BULK && tgt == 4);
    /* Start idle timer at t=25000 with fresh probes, then refresh probes at t=80000 before t=85000 sleep */
    CHECK(vlink_path_race_record_probe(&r, 2, 1, 32, 0, 24000) == 0);
    CHECK(vlink_path_race_record_probe(&r, 4, 1, 58, 0, 24000) == 0);
    CHECK(vlink_path_race_evaluate(&r, 25000, 0, &tgt) == VLINK_PROMOTE_NONE);
    CHECK(vlink_path_race_record_probe(&r, 2, 1, 32, 0, 80000) == 0);
    CHECK(vlink_path_race_record_probe(&r, 4, 1, 58, 0, 80000) == 0);
    CHECK(vlink_path_race_evaluate(&r, 85000, 0, &tgt) == VLINK_PROMOTE_DEACTIVATE_BULK && tgt == 4);
    /* Switching primary to active bulk path must clear active_bulk_id (primary != bulk invariant) */
    CHECK(vlink_path_race_evaluate(&r, 86000, 4, &tgt) == VLINK_PROMOTE_ACTIVATE_BULK && tgt == 4);
    vlink_path_race_set_active(&r, 4, 87000);
    CHECK(r.active_primary_id == 4 && r.active_bulk_id == 0);
    printf("[PASS] test_path_race_module\n");
}

static void test_handoff_token_module(void) {
    uint8_t key[32];
    memset(key, 0x5a, sizeof key);
    vlink_handoff_token tok;
    memset(&tok, 0, sizeof tok);
    strcpy(tok.service, "home/media/stream-sdk");
    memset(tok.target_pub, 'a', 64);
    memset(tok.client_pub, 'b', 64);
    strcpy(tok.role, "member");
    tok.issued_ms = 1700000000000ULL;
    tok.expires_ms = 1700000300000ULL;
    tok.cand_count = 2;
    tok.cands[0].tier = 1; tok.cands[0].port = 18090; strcpy(tok.cands[0].host, "2001:db8::1");
    tok.cands[1].tier = 2; tok.cands[1].port = 17021; strcpy(tok.cands[1].host, "relay.internal");

    uint8_t wire[VLINK_HANDOFF_MAX_WIRE];
    size_t wlen = 0;
    CHECK(vlink_handoff_issue(&tok, key, wire, sizeof wire, &wlen) == 0 && wlen > 151u);

    vlink_handoff_token out;
    CHECK(vlink_handoff_verify(wire, wlen, key, 1700000100000ULL, "home/media/stream-sdk", tok.client_pub, &out) == 0);
    CHECK(out.cand_count == 2 && out.cands[0].port == 18090 && strcmp(out.cands[1].host, "relay.internal") == 0);

    /* Reject expired, wrong service, wrong client, or 1-bit tamper */
    CHECK(vlink_handoff_verify(wire, wlen, key, 1700000300000ULL, "home/media/stream-sdk", tok.client_pub, &out) == -1);
    CHECK(vlink_handoff_verify(wire, wlen, key, 1700000100000ULL, "home/admin/mcp", tok.client_pub, &out) == -1);
    wire[10] ^= 0x01u;
    CHECK(vlink_handoff_verify(wire, wlen, key, 1700000100000ULL, "home/media/stream-sdk", tok.client_pub, &out) == -1);
    /* Reject invalid role, invalid tier, and all-zero key */
    vlink_handoff_token bad_tok = tok;
    strcpy(bad_tok.role, "superadmin");
    CHECK(vlink_handoff_issue(&bad_tok, key, wire, sizeof wire, &wlen) == -1);
    bad_tok = tok;
    bad_tok.cands[0].tier = 9;
    CHECK(vlink_handoff_issue(&bad_tok, key, wire, sizeof wire, &wlen) == -1);
    uint8_t zero_key[32] = {0};
    CHECK(vlink_handoff_issue(&tok, zero_key, wire, sizeof wire, &wlen) == -1);

    /* VLH2 Nebula-style asymmetric EdDSA offline signing & verification */
    uint8_t seed[32], sk[64], pk[32], wrong_pk[32], sk2[64];
    memset(seed, 0x42, sizeof seed);
    CHECK(vlink_handoff_keygen_eddsa(seed, sk, pk) == 0);
    seed[0] = 0x43;
    CHECK(vlink_handoff_keygen_eddsa(seed, sk2, wrong_pk) == 0);
    CHECK(vlink_handoff_keygen_eddsa(zero_key, sk2, wrong_pk) == -1);

    CHECK(vlink_handoff_issue_eddsa(&tok, sk, wire, sizeof wire, &wlen) == 0 && memcmp(wire, "VLH2", 4) == 0);
    CHECK(vlink_handoff_verify_eddsa(wire, wlen, pk, 1700000100000ULL, "home/media/stream-sdk", tok.client_pub, &out) == 0);
    CHECK(out.cand_count == 2 && strcmp(out.role, "member") == 0);
    CHECK(vlink_handoff_verify_eddsa(wire, wlen, wrong_pk, 1700000100000ULL, "home/media/stream-sdk", tok.client_pub, &out) == -1);
    wire[20] ^= 0x01u;
    CHECK(vlink_handoff_verify_eddsa(wire, wlen, pk, 1700000100000ULL, "home/media/stream-sdk", tok.client_pub, &out) == -1);
    /* Corrupted secret_key[32..63] must be rejected to prevent EdDSA nonce-collision scalar leak */
    sk[40] ^= 0x01u;
    CHECK(vlink_handoff_issue_eddsa(&tok, sk, wire, sizeof wire, &wlen) == -1);
    printf("[PASS] test_handoff_token_module (VLH1 + VLH2 EdDSA)\n");
}

static void on_rel_key(void *ctx, uint8_t kc) { *(int *)ctx += (int)kc; }
static void on_rel_mod(void *ctx, uint8_t m)  { *(int *)ctx += (int)m * 1000; }
static void on_rel_btn(void *ctx, uint8_t b)  { *(int *)ctx += (int)b * 100000; }

static void test_rt_input_module(void) {
    /* 1. Audio aging queue: >1s backlog trims oldest down to <=0.5s while advancing seq! */
    vlink_rt_audio_queue aq;
    vlink_rt_audio_init(&aq, 1000000ULL, 500000ULL);
    int16_t pcm[320] = {0};
    for (uint64_t i = 0; i < 60; ++i) { /* 60 * 20ms = 1.2s */
        pcm[0] = (int16_t)i;
        CHECK(vlink_rt_audio_push(&aq, i * 20000ULL, pcm, 320) == 0);
        if (i == 51) CHECK(aq.dropped_frames > 0 && aq.count <= 27u); /* Immediately trimmed to <= 0.5s */
    }
    CHECK(aq.dropped_frames > 0 && aq.count <= 50u);
    vlink_rt_audio_frame fr;
    CHECK(vlink_rt_audio_pop(&aq, &fr) == 1 && fr.seq > 0); /* Monotonic seq preserved across drops! */

    /* 2. Pointer accumulator + +8ms / +24ms stop-realign tails */
    vlink_rt_pointer pt;
    vlink_rt_pointer_init(&pt);
    vlink_rt_pointer_add(&pt, 10, -5, 1000);
    vlink_rt_pointer_add(&pt, 20, 15, 1002);
    int64_t ox = 0, oy = 0;
    CHECK(vlink_rt_pointer_poll_tail(&pt, 1009, &ox, &oy) == 0);
    CHECK(vlink_rt_pointer_poll_tail(&pt, 1010, &ox, &oy) == 1 && ox == 30 && oy == 10);
    CHECK(vlink_rt_pointer_poll_tail(&pt, 1025, &ox, &oy) == 0);
    CHECK(vlink_rt_pointer_poll_tail(&pt, 1026, &ox, &oy) == 1 && ox == 30 && oy == 10);
    CHECK(vlink_rt_pointer_poll_tail(&pt, 1050, &ox, &oy) == 0);

    /* 3. Disconnect ReleaseAll safety guard */
    vlink_input_guard g;
    vlink_input_guard_init(&g);
    vlink_input_guard_key(&g, 4, 1);
    vlink_input_guard_mod(&g, 0x02, 1);
    vlink_input_guard_button(&g, 0x01, 1);
    CHECK(vlink_input_guard_any_held(&g) == 1);
    int sum = 0;
    CHECK(vlink_input_guard_release_all(&g, &sum, on_rel_key, on_rel_mod, on_rel_btn) == 3u);
    CHECK(sum == 102004 && vlink_input_guard_any_held(&g) == 0);
    printf("[PASS] test_rt_input_module\n");
}

static void test_lan_group_module(void) {
    uint8_t psk1[32], psk2[32];
    /* Crockford Base32 normalization: dashes, spaces, case, I/L->1, O->0 */
    CHECK(vlink_group_derive_psk("ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789", psk1) == 0);
    CHECK(vlink_group_derive_psk("abcdefghjkmnpqrstvwxyzoil23456789", psk2) == -1); /* 33 chars */
    CHECK(vlink_group_derive_psk("abcd efgh jkmn pqrs tvwx yzOi 2345 6789", psk2) == 0);
    CHECK(memcmp(psk1, psk2, 32) == 0);
    CHECK(vlink_group_derive_psk("0000-0000-0000-0000-0000-0000-0000-0000", psk2) == -1);

    /* Anti-amplification 600B PROBE -> <=549B REPLY + token-bucket rate limiter */
    uint8_t nonce[VLINK_LAN_NONCE_LEN] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    uint8_t pub[32], wrong_pub[32];
    memset(pub, 0xaa, 32); memset(wrong_pub, 0xbb, 32);
    uint8_t probe[VLINK_LAN_PROBE_LEN], parsed_nonce[VLINK_LAN_NONCE_LEN];
    CHECK(vlink_lan_probe_build(nonce, 10000, probe) == 0);
    CHECK(vlink_lan_probe_parse(probe, sizeof probe, 10050, parsed_nonce) == 0);
    CHECK(memcmp(nonce, parsed_nonce, VLINK_LAN_NONCE_LEN) == 0);
    CHECK(vlink_lan_probe_parse(probe, 599, 10050, parsed_nonce) == -1); /* Short probe rejected */
    CHECK(vlink_lan_probe_parse(probe, sizeof probe, 10200, parsed_nonce) == -1); /* >120s skew */

    uint8_t reply[VLINK_LAN_REPLY_MAX];
    size_t rlen = 0;
    CHECK(vlink_lan_reply_build(nonce, pub, 17033, "workstation-a", reply, sizeof reply, &rlen) == 0);
    CHECK(rlen < VLINK_LAN_PROBE_LEN); /* Zero amplification invariant! */
    uint16_t rport = 0; char rname[64] = {0};
    CHECK(vlink_lan_reply_verify(reply, rlen, nonce, pub, &rport, rname, sizeof rname) == 0);
    CHECK(rport == 17033 && strcmp(rname, "workstation-a") == 0);
    CHECK(vlink_lan_reply_verify(reply, rlen, nonce, wrong_pub, &rport, rname, sizeof rname) == -1);
    /* Tampering tcp_port in LAN REPLY must fail tag verification */
    reply[25] ^= 0x01u;
    CHECK(vlink_lan_reply_verify(reply, rlen, nonce, pub, &rport, rname, sizeof rname) == -1);

    vlink_lan_ratelimit rl;
    vlink_lan_ratelimit_init(&rl, 3, 2);
    CHECK(vlink_lan_ratelimit_allow(&rl, 1000) == 1);
    CHECK(vlink_lan_ratelimit_allow(&rl, 1000) == 1);
    CHECK(vlink_lan_ratelimit_allow(&rl, 1000) == 1);
    CHECK(vlink_lan_ratelimit_allow(&rl, 1000) == 0); /* Burst exhausted */
    CHECK(vlink_lan_ratelimit_allow(&rl, 1500) == 1); /* Refilled 1 token after 500ms @ 2/s */
    printf("[PASS] test_lan_group_module\n");
}

static void on_test_pli(void *ctx, uint64_t now_ms) {
    (void)now_ms;
    (*(int *)ctx)++;
}

static void test_carrier_and_media_strategy_modules(void) {
    /* 1. Carrier registry + outsourced TCP tunnel adapter */
    vlink_carrier_registry creg;
    vlink_carrier_registry_init(&creg);
    CHECK(vlink_carrier_register(&creg, vlink_carrier_tcp_tunnel_ops(), NULL) == 0);
    CHECK(vlink_carrier_register(&creg, vlink_carrier_tcp_tunnel_ops(), NULL) == -1); /* duplicate */
    const vlink_carrier_slot *slot = vlink_carrier_find(&creg, "tcp-tunnel");
    CHECK(slot && (slot->ops->flags & VLINK_CARRIER_OUTSOURCED));

    /* 2. AWDL/BLE privacy hint + Windows BLE GATT OPEN/DATA/CLOSE framing */
    uint8_t pub[32], other_pub[32], salt[8] = {9,8,7,6,5,4,3,2}, hint[16];
    memset(pub, 0x22, 32); memset(other_pub, 0x33, 32);
    CHECK(vlink_near_make_hint(pub, salt, hint) == 0);
    CHECK(vlink_near_match_hint(pub, salt, hint) == 1);
    CHECK(vlink_near_match_hint(other_pub, salt, hint) == 0);

    uint8_t gbuf[64], gnonce[8] = {1,1,2,2,3,3,4,4}, out_nonce[8];
    size_t glen = 0; vlink_gatt_op gop; const uint8_t *gpl = NULL; uint16_t gplen = 0;
    CHECK(vlink_gatt_encode(VLINK_GATT_OP_OPEN, gnonce, NULL, 0, gbuf, sizeof gbuf, &glen) == 0);
    CHECK(vlink_gatt_decode(gbuf, glen, &gop, out_nonce, &gpl, &gplen) == 0 && gop == VLINK_GATT_OP_OPEN);
    CHECK(vlink_gatt_encode(VLINK_GATT_OP_DATA, gnonce, (const uint8_t *)"hello", 5, gbuf, sizeof gbuf, &glen) == 0);
    CHECK(vlink_gatt_decode(gbuf, glen, &gop, out_nonce, &gpl, &gplen) == 0 && gop == VLINK_GATT_OP_DATA && gplen == 5 && memcmp(gpl, "hello", 5) == 0);

    /* 3. Standalone GOP-aware media strategy (M+N decoupled over carrier telemetry) */
    int plis = 0;
    vlink_gop_strategy gop_s;
    vlink_gop_strategy_init(&gop_s, 100000u, 150u, 500u, on_test_pli, &plis);
    vlink_media_telemetry ok_tel = {.tx_queued_bytes = 4096, .max_dgram_bytes = 1200};
    vlink_media_telemetry hot_tel = {.tx_queued_bytes = 200000, .max_dgram_bytes = 0};

    /* SPS/PPS config is NEVER dropped even under congestion */
    vlink_media_frame_meta cfg = {.frame_id = 1, .capture_ms = 100, .payload_len = 64, .is_config = 1};
    CHECK(vlink_gop_strategy_decide(&gop_s, &cfg, &hot_tel, 1000) == VLINK_MEDIA_SEND_STREAM);

    /* Fresh small delta on datagram-capable carrier -> SEND_DATAGRAM */
    vlink_media_frame_meta p1 = {.frame_id = 2, .capture_ms = 1000, .payload_len = 900};
    CHECK(vlink_gop_strategy_decide(&gop_s, &p1, &ok_tel, 1020) == VLINK_MEDIA_SEND_DATAGRAM);

    /* Congested delta -> DROP_WAIT_IDR + triggers rate-limited PLI */
    vlink_media_frame_meta p2 = {.frame_id = 3, .capture_ms = 1040, .payload_len = 4000};
    CHECK(vlink_gop_strategy_decide(&gop_s, &p2, &hot_tel, 1050) == VLINK_MEDIA_DROP_WAIT_IDR);
    CHECK(plis == 1 && gop_s.awaiting_idr == 1);
    /* Subsequent delta 100ms later still drops but does NOT spam PLI (<500ms interval) */
    CHECK(vlink_gop_strategy_decide(&gop_s, &p2, &ok_tel, 1150) == VLINK_MEDIA_DROP_WAIT_IDR);
    CHECK(plis == 1);
    /* New IDR keyframe clears awaiting_idr and resumes streaming */
    vlink_media_frame_meta idr = {.frame_id = 4, .capture_ms = 1200, .payload_len = 50000, .is_keyframe = 1};
    CHECK(vlink_gop_strategy_decide(&gop_s, &idr, &ok_tel, 1210) == VLINK_MEDIA_SEND_STREAM);
    CHECK(gop_s.awaiting_idr == 0);
    printf("[PASS] test_carrier_and_media_strategy_modules\n");
}

static void test_local_ipc_module(void) {
    /* 1. Tier 1: Live OS-kernel-authenticated UDS server <-> client round-trip + bounded IME timeout */
    char sock_path[128];
    snprintf(sock_path, sizeof sock_path, "/tmp/vlink-ipc-test-%d.sock", (int)getpid());
    unlink(sock_path);

    vlink_ipc_server *srv = NULL, *dup_srv = NULL;
    vlink_ipc_conn *cli = NULL, *acc = NULL;
    CHECK(vlink_ipc_listen(sock_path, VLINK_IPC_SAME_UID_ONLY | VLINK_IPC_EXCLUSIVE_FIRST_INSTANCE, &srv) == 0 && srv != NULL);
    /* Exclusive lock MUST reject a second server attempting to hijack the same endpoint! */
    CHECK(vlink_ipc_listen(sock_path, VLINK_IPC_SAME_UID_ONLY | VLINK_IPC_EXCLUSIVE_FIRST_INSTANCE, &dup_srv) != 0 && dup_srv == NULL);
    CHECK(vlink_ipc_server_fd(srv) >= 0);
    /* Wake pipe must wake accept immediately (returns 0 without waiting 5000 ms) */
    vlink_ipc_server_wake(srv);
    CHECK(vlink_ipc_accept(srv, 5000, &acc) == 0 && acc == NULL);

    CHECK(vlink_ipc_connect(sock_path, VLINK_IPC_SAME_UID_ONLY, 200, &cli) == 0 && cli != NULL);
    CHECK(vlink_ipc_accept(srv, 200, &acc) == 1 && acc != NULL);

    /* Verify OS kernel retrieved peer UID + PID + executable image path */
    vlink_ipc_peer_cred cred;
    CHECK(vlink_ipc_peer_credentials(acc, &cred) == 0 && cred.verified == 1 && cred.uid == (uint32_t)geteuid());
    char img_path[512] = {0};
    CHECK(vlink_ipc_peer_image_path(acc, img_path, sizeof img_path) == 0 && strstr(img_path, "test_modules_extra") != NULL);

    /* Non-destructive poll_disconnect: 0 idle -> 2 readable (bytes intact!) -> 1 on peer close */
    CHECK(vlink_ipc_poll_disconnect(acc, 0) == 0);
    const char *msg = "ime-keystroke-commit";
    CHECK(vlink_ipc_send_frame(cli, 0x01, 0x22, msg, (uint32_t)strlen(msg), 50) == 0);
    CHECK(vlink_ipc_poll_disconnect(acc, 50) == 2); /* Data ready without consuming! */
    uint8_t rlane = 0, rtype = 0, rbuf[64];
    uint32_t rlen = 0;
    CHECK(vlink_ipc_recv_frame(acc, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 50) == 1);
    CHECK(rlane == 0x01 && rtype == 0x22 && rlen == strlen(msg) && memcmp(rbuf, msg, rlen) == 0);

    /* Bounded timeout returns 0 cleanly without blocking forever (critical for IME hosts) */
    CHECK(vlink_ipc_recv_frame(acc, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 2) == 0);
    CHECK(vlink_ipc_send_frame(cli, 1, 2, "ok", 2, 50) == 0);
    CHECK(vlink_ipc_recv_frame(acc, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 50) == 1 && rlen == 2);

    vlink_ipc_outbox *q = vlink_ipc_outbox_create(cli, 96, 256);
    CHECK(q && vlink_ipc_outbox_enqueue(q, 1, 5, 1, NULL, 0) == -1);
    CHECK(vlink_ipc_outbox_enqueue(q, 3, 9, 1, NULL, 0) == 0);
    char owned[4] = "one";
    CHECK(vlink_ipc_outbox_enqueue(q, 3, 9, 2, owned, 3) == 0);
    owned[0] = 'X';
    for (int i = 0; i < 32 && vlink_ipc_outbox_writable(q, 3, 0); ++i)
        CHECK(vlink_ipc_outbox_enqueue(q, 3, 9, 1, NULL, 0) == 0);
    CHECK(vlink_ipc_outbox_enqueue(q, 3, 9, 1, NULL, 0) == -2 && vlink_ipc_outbox_bytes(q, 3) <= 256);
    vlink_ipc_outbox_pause_bulk(q, 1);
    CHECK(vlink_ipc_outbox_enqueue(q, 1, 7, 0, "stop", 4) == 0);
    CHECK(vlink_ipc_outbox_step(q, 50) == 1 && vlink_ipc_outbox_step(q, 50) == 0);
    CHECK(vlink_ipc_recv_frame(acc, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 50) == 1);
    CHECK(rlane == 1 && rtype == 7 && rlen == 4 && !memcmp(rbuf, "stop", 4));
    CHECK(vlink_ipc_outbox_cancel(q, 1) > 1 && vlink_ipc_outbox_cancel(q, 1) == 0);
    vlink_ipc_outbox_pause_bulk(q, 0);
    CHECK(vlink_ipc_outbox_writable(q, 3, 1) && vlink_ipc_outbox_step(q, 50) == 1);
    CHECK(vlink_ipc_recv_frame(acc, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 50) == 1);
    CHECK(rlane == 3 && rlen == 3 && !memcmp(rbuf, "one", 3));
    CHECK(!vlink_ipc_outbox_bytes(q, 1) && !vlink_ipc_outbox_bytes(q, 3));
    vlink_ipc_outbox_destroy(q);

    vlink_ipc_conn_close(cli);
    CHECK(vlink_ipc_poll_disconnect(acc, 100) == 1); /* Instant disconnect detection! */
    vlink_ipc_conn_close(acc);

    /* A timeout after a partial header or body cannot be retried on the stream. */
    const uint8_t partial[] = {1, 2, 0, 0, 0, 2, 'a'};
    const size_t partial_sizes[] = {3, sizeof partial};
    for (size_t i = 0; i < sizeof partial_sizes / sizeof partial_sizes[0]; ++i) {
        cli = acc = NULL;
        CHECK(vlink_ipc_connect(sock_path, VLINK_IPC_SAME_UID_ONLY, 200, &cli) == 0);
        CHECK(vlink_ipc_accept(srv, 200, &acc) == 1);
        CHECK(write(vlink_ipc_conn_fd(cli), partial, partial_sizes[i]) == (ssize_t)partial_sizes[i]);
        CHECK(vlink_ipc_recv_frame(acc, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 10) == -1);
        CHECK(vlink_ipc_send_frame(cli, 1, 2, "ok", 2, 50) == 0);
        CHECK(vlink_ipc_recv_frame(acc, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 50) == -1);
        CHECK(vlink_ipc_send_frame(acc, 1, 2, "ok", 2, 50) == -1);
        vlink_ipc_conn_close(cli);
        vlink_ipc_conn_close(acc);
    }

    /* Force a partial write with a frame larger than the socket send buffer. */
    cli = acc = NULL;
    CHECK(vlink_ipc_connect(sock_path, VLINK_IPC_SAME_UID_ONLY, 200, &cli) == 0);
    CHECK(vlink_ipc_accept(srv, 200, &acc) == 1);
    int sndbuf = 4096;
    CHECK(setsockopt(vlink_ipc_conn_fd(cli), SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf) == 0);
    const uint32_t large_len = 128u * 1024u;
    uint8_t *large = (uint8_t *)calloc(1, large_len);
    CHECK(large != NULL);
    CHECK(vlink_ipc_send_frame(cli, 1, 2, large, large_len, 10) == -1);
    CHECK(vlink_ipc_poll_disconnect(acc, 0) == 2);
    CHECK(vlink_ipc_send_frame(cli, 1, 2, "ok", 2, 50) == -1);
    CHECK(vlink_ipc_recv_frame(cli, &rlane, &rtype, rbuf, sizeof rbuf, &rlen, 0) == -1);
    free(large);
    vlink_ipc_conn_close(cli);
    vlink_ipc_conn_close(acc);
    vlink_ipc_server_close(srv);

    /* 2. Tier 2: Zero-copy lock-free SPSC shared-memory ring wraparound stress */
    size_t backing_sz = vlink_shm_ring_required_bytes(4096u);
    CHECK(backing_sz == sizeof(vlink_shm_ring_hdr) + 4096u);
    uint8_t *backing = (uint8_t *)calloc(1, backing_sz);
    CHECK(backing != NULL);

    vlink_shm_ring prod, cons;
    CHECK(vlink_shm_ring_init(&prod, backing, backing_sz, 4096u) == 0);
    CHECK(vlink_shm_ring_attach(&cons, backing, backing_sz) == 0);

    uint8_t frame_in[300], frame_out[300];
    for (int round = 0; round < 50; ++round) { /* 50 * 306B > 15 KiB => multiple ring wraparounds! */
        memset(frame_in, (uint8_t)(round + 1), sizeof frame_in);
        CHECK(vlink_shm_ring_push(&prod, 0x02, 0x20, frame_in, sizeof frame_in) == 1);
        CHECK(vlink_shm_ring_pop(&cons, &rlane, &rtype, frame_out, sizeof frame_out, &rlen) == 1);
        CHECK(rlane == 0x02 && rtype == 0x20 && rlen == sizeof frame_in && memcmp(frame_in, frame_out, rlen) == 0);
    }
    CHECK(vlink_shm_ring_pop(&cons, &rlane, &rtype, frame_out, sizeof frame_out, &rlen) == 0);
    /* Verify process-private cached capacity/mask resists untrusted SHM header tampering (TOCTOU) */
    cons.hdr->mask = 0xffffffffu;
    cons.hdr->capacity = 1u;
    CHECK(vlink_shm_ring_push(&prod, 0x02, 0x20, "safe", 4) == 1);
    CHECK(vlink_shm_ring_pop(&cons, &rlane, &rtype, frame_out, sizeof frame_out, &rlen) == 1 && rlen == 4);
    free(backing);

    /* 3. Cross-process named SHM region create/attach/close round-trip */
    char shm_name[28];
    snprintf(shm_name, sizeof shm_name, "vlshm-%d", (int)getpid());
    vlink_shm_region *reg_a = NULL, *reg_b = NULL;
    vlink_shm_ring ring_a, ring_b;
    CHECK(vlink_shm_region_create(shm_name, 4096u, 0, &reg_a, &ring_a) == 0);
    CHECK(vlink_shm_region_attach(shm_name, 4096u, &reg_b, &ring_b) == 0);
    CHECK(vlink_shm_ring_push(&ring_a, 0x02, 0x20, "pcm16", 5) == 1);
    CHECK(vlink_shm_ring_pop(&ring_b, &rlane, &rtype, rbuf, sizeof rbuf, &rlen) == 1);
    CHECK(rlen == 5 && memcmp(rbuf, "pcm16", 5) == 0);
    vlink_shm_region_close(reg_b);
    vlink_shm_region_close(reg_a);
    printf("[PASS] test_local_ipc_module (UDS + kernel cred + lock-free SPSC SHM ring + named SHM region)\n");
}

static size_t g_sdp_calls;
static void test_sdp_cb(void *ctx, const char *from_pub, const uint8_t *sdp, size_t len) {
    (void)ctx;
    if (from_pub && strlen(from_pub) == 64 && sdp && len == 8 && memcmp(sdp, "v=0\r\nsdp", 8) == 0)
        g_sdp_calls++;
}

static void test_mesh_ctrl_and_socks_modules(void) {
    vlink_ext_registry reg;
    vlink_ext_registry_init(&reg);
    vlink_mesh_roster roster;
    g_sdp_calls = 0;
    uint8_t ctrl_key[32];
    memset(ctrl_key, 0x7a, sizeof ctrl_key);
    vlink_mesh_roster_init(&roster, ctrl_key, test_sdp_cb, NULL);
    CHECK(vlink_mesh_ctrl_register(&reg, &roster) == 0);
    CHECK((vlink_ext_negotiate(&reg, VLINK_MESH_CAP_BIT) & VLINK_MESH_CAP_BIT) != 0);

    const char *pub_nas = "1111111111111111111111111111111111111111111111111111111111111111";
    const char *pub_mac = "2222222222222222222222222222222222222222222222222222222222222222";
    CHECK(vlink_mesh_roster_upsert(&roster, pub_nas, "nas", "home-site", "admin", 1, 1000) == 0);
    /* Duplicate hostname & reserved "localhost" must be rejected */
    CHECK(vlink_mesh_roster_upsert(&roster, pub_mac, "nas", "work-site", "member", 0, 1000) != 0);
    CHECK(vlink_mesh_roster_upsert(&roster, pub_mac, "localhost", "work-site", "member", 0, 1000) != 0);

    /* Authenticated wire UPSERT via vlink_ext_dispatch; 1-bit tamper MUST fail MAC! */
    vlink_mesh_node mac_node;
    memset(&mac_node, 0, sizeof mac_node);
    strcpy(mac_node.pubkey, pub_mac);
    strcpy(mac_node.hostname, "workstation");
    strcpy(mac_node.site_id, "office");
    strcpy(mac_node.role, "member");
    uint8_t wire[256];
    size_t wlen = 0;
    CHECK(vlink_mesh_encode_upsert(&mac_node, ctrl_key, wire, sizeof wire, &wlen) == 0);
    wire[5] ^= 1; /* Tamper 1 bit */
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_UPSERT, wire, wlen) != 0);
    wire[5] ^= 1; /* Restore */
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_UPSERT, wire, wlen) == 0);
    /* Replay of same/older upsert_gen must be rejected (blocks privilege downgrade replay) */
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_UPSERT, wire, wlen) != 0);
    mac_node.upsert_gen = 2;
    strcpy(mac_node.role, "guest");
    CHECK(vlink_mesh_encode_upsert(&mac_node, ctrl_key, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_UPSERT, wire, wlen) == 0);
    CHECK(strcmp(vlink_mesh_lookup_key(&roster, pub_mac)->role, "guest") == 0);

    /* 0x90 HELLO updates last_seen_ms for known peers, blocks UINT64_MAX poisoning and spoofed auth_peer */
    CHECK(vlink_mesh_encode_hello(pub_mac, UINT64_MAX, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_HELLO, wire, wlen) != 0);
    CHECK(vlink_mesh_roster_set_auth_peer(&roster, pub_nas) == 0);
    CHECK(vlink_mesh_encode_hello(pub_mac, 5555, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_HELLO, wire, wlen) != 0);
    CHECK(vlink_mesh_encode_sdp(pub_mac, (const uint8_t *)"v=0\r\nsdp", 8, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_SDP_SIGNAL, wire, wlen) != 0);
    CHECK(vlink_mesh_roster_set_auth_peer(&roster, NULL) == 0);
    CHECK(vlink_mesh_encode_hello(pub_mac, 5555, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_HELLO, wire, wlen) == 0);
    CHECK(vlink_mesh_lookup_host(&roster, "workstation.vlink")->last_seen_ms == 5555);

    /* MagicDNS (*.vlink & bare label) + Virtual IP 100.64.x.y reverse lookup */
    const vlink_mesh_node *found = vlink_mesh_lookup_host(&roster, "NAS.VLINK.");
    CHECK(found && strcmp(found->pubkey, pub_nas) == 0 && found->vip[0] == 100u && (found->vip[1] & 0xc0u) == 64u);
    CHECK(vlink_mesh_lookup_vip(&roster, found->vip) == found);
    CHECK(vlink_mesh_lookup_host(&roster, "workstation.vlink") != NULL);

    /* WebRTC SDP signaling over vlink_ext (0x93): accepts known peer, rejects unknown peer */
    CHECK(vlink_mesh_encode_sdp(pub_mac, (const uint8_t *)"v=0\r\nsdp", 8, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_SDP_SIGNAL, wire, wlen) == 0);
    CHECK(g_sdp_calls == 1);
    const char *pub_unk = "3333333333333333333333333333333333333333333333333333333333333333";
    CHECK(vlink_mesh_encode_sdp(pub_unk, (const uint8_t *)"v=0\r\nsdp", 8, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_SDP_SIGNAL, wire, wlen) != 0);

    /* Authenticated global revocation broadcast: monotonic gen, prevents resurrection & blocks SDP */
    CHECK(vlink_mesh_encode_revoke(pub_mac, 5, ctrl_key, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_REVOKE, wire, wlen) == 0);
    CHECK(roster.revocation_gen == 5 && vlink_mesh_is_revoked(&roster, pub_mac));
    /* Downgrade gen=4 must be rejected */
    CHECK(vlink_mesh_encode_revoke(pub_unk, 4, ctrl_key, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_REVOKE, wire, wlen) != 0);
    CHECK(vlink_mesh_lookup_host(&roster, "workstation") == NULL);
    CHECK(vlink_mesh_roster_upsert(&roster, pub_mac, "workstation", "office", "member", 0, 2000) != 0);
    CHECK(vlink_mesh_encode_sdp(pub_mac, (const uint8_t *)"v=0\r\nsdp", 8, wire, sizeof wire, &wlen) == 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_MESH_CAP_BIT, VLINK_MESH_MSG_SDP_SIGNAL, wire, wlen) != 0);

    /* Userspace SOCKS5 (RFC 1928) + MagicDNS + SSRF / domain-smuggling guards */
    uint8_t greet[] = {0x05, 0x02, 0x02, 0x00}, greply[2] = {0};
    CHECK(vlink_mesh_socks_parse_greeting(greet, sizeof greet, greply) == 4 && greply[0] == 0x05 && greply[1] == 0x00);

    uint8_t req_dom[] = {0x05, 0x01, 0x00, 0x03, 9, 'n','a','s','.','v','l','i','n','k', 0x1f, 0xa0};
    vlink_socks_target tgt;
    vlink_socks_reply rep = VLINK_SOCKS_REP_GENERAL_FAILURE;
    CHECK(vlink_mesh_socks_parse_connect(req_dom, sizeof req_dom, &tgt, &rep) == (int)sizeof req_dom);
    CHECK(tgt.port == 8096 && strcmp(tgt.domain, "nas.vlink") == 0);

    vlink_socks_policy pol = {.allow_loopback = 0, .allow_private_lan = 1, .allow_exit_node = 1};
    const vlink_mesh_node *routed = NULL;
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_OK && routed == found);

    /* SSRF smuggling tests EVEN WITH allow_exit_node=1: "localhost.", "127.0.0.1", "0x7f.1", "::ffff:127.0.0.1", IMDS */
    uint8_t req_lo_dot[] = {0x05,0x01,0x00,0x03, 10, 'l','o','c','a','l','h','o','s','t','.', 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_lo_dot, sizeof req_lo_dot, &tgt, &rep) == (int)sizeof req_lo_dot);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    uint8_t req_hex_lo[] = {0x05,0x01,0x00,0x03, 6, '0','x','7','f','.','1', 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_hex_lo, sizeof req_hex_lo, &tgt, &rep) == (int)sizeof req_hex_lo);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    /* Reject octal/leading-zero IPv4 ("010.8.8.8" -> octal 8.8.8.8) & bare numeric IP ("2130706433") */
    uint8_t req_oct[] = {0x05,0x01,0x00,0x03, 9, '0','1','0','.','8','.','8','.','8', 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_oct, sizeof req_oct, &tgt, &rep) == (int)sizeof req_oct);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    uint8_t req_num[] = {0x05,0x01,0x00,0x03, 10, '2','1','3','0','7','0','6','4','3','3', 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_num, sizeof req_num, &tgt, &rep) == (int)sizeof req_num);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    uint8_t req_dom_imds[] = {0x05,0x01,0x00,0x03, 15, '1','6','9','.','2','5','4','.','1','6','9','.','2','5','4', 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_dom_imds, sizeof req_dom_imds, &tgt, &rep) == (int)sizeof req_dom_imds);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    uint8_t req_mapped_lo[] = {0x05,0x01,0x00,0x04, 0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1, 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_mapped_lo, sizeof req_mapped_lo, &tgt, &rep) == (int)sizeof req_mapped_lo);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    /* IPv6 SSRF: AWS EC2 IMDS fd00:ec2::254, v4-compat ::127.0.0.1, v4-translated ::ffff:0:127.0.0.1, 6to4 2002::/16 */
    uint8_t req_v6_imds[] = {0x05,0x01,0x00,0x04, 0xfd,0x00,0x0e,0xc2,0,0,0,0,0,0,0,0,0,0,0x02,0x54, 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_v6_imds, sizeof req_v6_imds, &tgt, &rep) == (int)sizeof req_v6_imds);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    uint8_t req_v6_compat[] = {0x05,0x01,0x00,0x04, 0,0,0,0,0,0,0,0,0,0,0,0,127,0,0,1, 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_v6_compat, sizeof req_v6_compat, &tgt, &rep) == (int)sizeof req_v6_compat);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    uint8_t req_v6_6to4[] = {0x05,0x01,0x00,0x04, 0x20,0x02,127,0,0,1,0,0,0,0,0,0,0,0,0,1, 0x00,0x50};
    CHECK(vlink_mesh_socks_parse_connect(req_v6_6to4, sizeof req_v6_6to4, &tgt, &rep) == (int)sizeof req_v6_6to4);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);

    /* Public domain respects allow_exit_node flag */
    pol.allow_exit_node = 0;
    uint8_t req_pub[] = {0x05,0x01,0x00,0x03, 11, 'e','x','a','m','p','l','e','.','c','o','m', 0x01,0xbb};
    CHECK(vlink_mesh_socks_parse_connect(req_pub, sizeof req_pub, &tgt, &rep) == (int)sizeof req_pub);
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_NOT_ALLOWED);
    pol.allow_exit_node = 1;
    CHECK(vlink_mesh_socks_route(&tgt, &pol, &roster, &routed) == VLINK_SOCKS_REP_OK && routed == NULL);

    uint8_t srep[10];
    CHECK(vlink_mesh_socks_build_reply(VLINK_SOCKS_REP_OK, srep) == 10 && srep[0] == 0x05 && srep[1] == 0x00);
    printf("[PASS] test_mesh_ctrl_and_socks_modules (auth MAC, 100.64.x.y VIP, MagicDNS, HELLO/SDP 0x93, RFC1928 SOCKS5 + SSRF guards)\n");
}

typedef struct sync_test_stats {
    unsigned acks, losses, dgrams;
    uint32_t last_rtt;
    uint64_t last_tag;
    uint64_t replayed_ids[8];
    unsigned replayed_n;
} sync_test_stats;

static void on_sync_ack(void *ctx, uint16_t seq, uint64_t tag, uint32_t rtt_ms) {
    (void)seq;
    sync_test_stats *st = (sync_test_stats *)ctx;
    st->acks++; st->last_rtt = rtt_ms; st->last_tag = tag;
}
static void on_sync_loss(void *ctx, uint16_t seq, uint64_t tag) {
    (void)seq;
    sync_test_stats *st = (sync_test_stats *)ctx;
    st->losses++; st->last_tag = tag;
}
static void on_sync_dgram(void *ctx, uint16_t seq, const uint8_t *p, size_t n) {
    (void)seq; (void)p; (void)n;
    ((sync_test_stats *)ctx)->dgrams++;
}
static int on_sync_replay(void *ctx, const vlink_sync_event *ev) {
    sync_test_stats *st = (sync_test_stats *)ctx;
    if (st->replayed_n < 8) st->replayed_ids[st->replayed_n++] = ev->event_id;
    return 0;
}

static void test_sync_plugin_module(void) {
    /* 1. 16-bit wrapping sequence & 64-bit ACK/Loss notification bitmask */
    CHECK(vlink_sync_seq_more_recent(1, 65534) == 1);
    CHECK(vlink_sync_seq_more_recent(65534, 1) == 0);

    sync_test_stats st_a = {0}, st_b = {0};
    vlink_sync_ack a, b;
    vlink_sync_ack_init(&a, on_sync_ack, on_sync_loss, &st_a);
    vlink_sync_ack_init(&b, on_sync_ack, on_sync_loss, &st_b);
    a.next_send_seq = 65534u; /* Force immediate 16-bit wraparound across 65535 -> 0! */

    uint8_t hdr0[VLINK_SYNC_ACK_HDR_LEN], hdr1[VLINK_SYNC_ACK_HDR_LEN], hdr2[VLINK_SYNC_ACK_HDR_LEN], bhdr[VLINK_SYNC_ACK_HDR_LEN];
    uint16_t s0, s1, s2, bs0;
    /* Verify simultaneous first packet (HAS_ACK=0) NEVER falsely ACKs seq=0! */
    vlink_sync_ack p1, p2;
    sync_test_stats sp1 = {0};
    vlink_sync_ack_init(&p1, on_sync_ack, on_sync_loss, &sp1);
    vlink_sync_ack_init(&p2, NULL, NULL, NULL);
    CHECK(vlink_sync_ack_write_hdr(&p1, 10, 777, hdr0, &s0) == 0 && s0 == 0u);
    CHECK(vlink_sync_ack_write_hdr(&p2, 10, 888, bhdr, &bs0) == 0 && (bhdr[0] & VLINK_SYNC_HDR_HAS_ACK) == 0u);
    CHECK(vlink_sync_ack_read_hdr(&p1, bhdr, 15, NULL) == 0);
    CHECK(sp1.acks == 0 && sp1.losses == 0); /* Zero false-ACK on seq=0! */

    /* Forged future peer_ack (1000 when only seq=0 was sent) must NOT declare seq=0 lost or poison highest_peer_ack */
    uint8_t bad_ack[VLINK_SYNC_ACK_HDR_LEN] = {VLINK_SYNC_HDR_HAS_ACK, 0, 5, 0x03, 0xe8, 0,0,0,0,0,0,0,0};
    CHECK(vlink_sync_ack_read_hdr(&p1, bad_ack, 20, NULL) == 0);
    CHECK(sp1.losses == 0 && !p1.has_peer_ack);

    CHECK(vlink_sync_ack_write_hdr(&a, 100, 1001, hdr0, &s0) == 0 && s0 == 65534u);
    CHECK(vlink_sync_ack_write_hdr(&a, 110, 1002, hdr1, &s1) == 0 && s1 == 65535u); /* simulate drop! */
    CHECK(vlink_sync_ack_write_hdr(&a, 120, 1003, hdr2, &s2) == 0 && s2 == 0u);

    /* Peer B receives s0 and s2 (skipping s1), then replies with ACK header */
    CHECK(vlink_sync_ack_read_hdr(&b, hdr0, 115, NULL) == 0);
    CHECK(vlink_sync_ack_read_hdr(&b, hdr2, 135, NULL) == 0);
    CHECK(vlink_sync_ack_read_hdr(&b, hdr2, 136, NULL) == 1); /* Duplicate detected cleanly! */
    CHECK(vlink_sync_ack_write_hdr(&b, 140, 2001, bhdr, &bs0) == 0);

    /* Sender A reads B's ACK header: s0 & s2 ACKed with exact RTT, s1 stays unacked until timeout */
    CHECK(vlink_sync_ack_read_hdr(&a, bhdr, 150, NULL) == 0);
    CHECK(st_a.acks == 2 && st_a.losses == 0);
    vlink_sync_ack_sweep_timeouts(&a, 300, 100);
    CHECK(st_a.losses == 1 && st_a.last_tag == 1002);

    /* 2. Clock offset + RFC 3550 adaptive jitter delay */
    vlink_sync_clock clk;
    vlink_sync_clock_init(&clk);
    CHECK(vlink_sync_clock_sample(&clk, 1000, 5020, 1040) == 0); /* rtt=40ms, offset=+4000ms */
    CHECK(vlink_sync_clock_sample(&clk, 1100, 5130, 1160) == 0); /* rtt=60ms */
    uint32_t dly = vlink_sync_clock_target_delay_ms(&clk, 15, 200);
    CHECK(dly >= 15 && dly <= 60 && clk.offset_ms > 3950.0 && clk.offset_ms < 4050.0);

    /* 3. Mobile reconnect-resume replay ring + GAP_TOO_OLD */
    vlink_sync_replay_log log;
    vlink_sync_replay_init(&log);
    uint64_t eid = 0;
    for (int i = 0; i < 5; ++i) {
        uint8_t payload[4] = {(uint8_t)i, 1, 2, 3};
        CHECK(vlink_sync_replay_push(&log, 0, payload, sizeof payload, &eid) == 0);
    }
    CHECK(eid == 5);
    sync_test_stats rep_st = {0};
    CHECK(vlink_sync_replay_since(&log, 2, on_sync_replay, &rep_st) == 3);
    CHECK(rep_st.replayed_n == 3 && rep_st.replayed_ids[0] == 3 && rep_st.replayed_ids[2] == 5);
    /* Push >128 more events so last_seen=2 falls out of ring -> GAP_TOO_OLD (-2) */
    for (int i = 0; i < 140; ++i) {
        uint8_t b1 = (uint8_t)i;
        CHECK(vlink_sync_replay_push(&log, 0, &b1, 1, &eid) == 0);
    }
    CHECK(vlink_sync_replay_since(&log, 2, on_sync_replay, &rep_st) == VLINK_SYNC_GAP_TOO_OLD);

    /* 4. Keyed UNRELIABLE_LATEST coalesce table */
    vlink_sync_latest lq;
    vlink_sync_latest_init(&lq);
    CHECK(vlink_sync_latest_put(&lq, 2, 42, (const uint8_t *)"old", 3) == 0);
    CHECK(vlink_sync_latest_put(&lq, 2, 42, (const uint8_t *)"new!", 4) == 0);
    CHECK(lq.overwritten == 1);
    uint8_t out_ch = 0, out_b[16]; uint64_t out_k = 0; size_t out_n = 0;
    CHECK(vlink_sync_latest_pop(&lq, &out_ch, &out_k, out_b, sizeof out_b, &out_n) == 1);
    CHECK(out_ch == 2 && out_k == 42 && out_n == 4 && memcmp(out_b, "new!", 4) == 0);
    CHECK(vlink_sync_latest_pop(&lq, &out_ch, &out_k, out_b, sizeof out_b, &out_n) == 0);

    /* 5. Plug into vlink_ext_registry (`0xA0..0xAF`, cap `1u << 17`) */
    vlink_ext_registry reg;
    vlink_ext_registry_init(&reg);
    vlink_sync_ext_ctx sctx = {.ack = &b, .clock = &clk, .on_datagram = on_sync_dgram, .user_ctx = &st_b};
    CHECK(vlink_sync_register(&reg, &sctx) == 0);
    uint8_t wire[VLINK_SYNC_ACK_HDR_LEN + 4];
    CHECK(vlink_sync_ack_write_hdr(&a, 400, 1004, wire, &s0) == 0);
    memcpy(wire + VLINK_SYNC_ACK_HDR_LEN, "PING", 4);
    CHECK(vlink_ext_dispatch(&reg, VLINK_SYNC_CAP_BIT, VLINK_SYNC_MSG_DATAGRAM, wire, sizeof wire) == 0);
    CHECK(st_b.dgrams == 1);

    printf("[PASS] test_sync_plugin_module (64-bit ACK/Loss wraparound, EWMA jitter/clock, mobile replay ring, UNRELIABLE_LATEST)\n");
}

static void test_multipath_bonding_module(void) {
    vlink_mp_scheduler mp;
    uint32_t ids[VLINK_MP_MAX_PATHS];

    /* 1. MAIN_BACKUP: starts on relay (path 2), requires 2 consecutive TELEMETRY-EPOCH wins to promote! */
    vlink_mp_init(&mp, VLINK_MP_MAIN_BACKUP);
    CHECK(vlink_mp_update_path(&mp, 2, 2, 1, 52, 0, 5u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2);
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 20, 0, 10u * 1024u * 1024u) == 0);
    /* Burst select() calls within the SAME telemetry sample must NOT bypass 2-sample hysteresis! */
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2);
    /* 2nd telemetry sample confirms path 1 -> promoted to Direct IPv6! */
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 19, 0, 10u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 1);

    /* Cross-tier RTT spike (>failover_rtt_ms 400ms) on tier=1 fails over to healthy tier=2 relay! */
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 900, 0, 10u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 1); /* 1st spike sample */
    /* Updating an unrelated 3rd path OR routine heartbeat on the non-triggering peer MUST NOT advance hysteresis! */
    CHECK(vlink_mp_update_path(&mp, 3, 3, 1, 120, 0, 10u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 1);
    CHECK(vlink_mp_update_path(&mp, 2, 2, 1, 52, 0, 5u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 1);
    vlink_mp_remove_path(&mp, 3);
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 920, 0, 10u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2); /* 2nd spike sample: cross-tier failover! */

    /* Primary recovers across 2 samples then degrades (>15% loss) -> immediate failover */
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 20, 0, 10u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2);
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 20, 0, 10u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 1);
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 20, 250, 10u * 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2);

    /* 2. REDUNDANT: returns ALL healthy paths fastest-first + 256-packet sliding deduplicator */
    CHECK(vlink_mp_update_path(&mp, 1, 1, 1, 20, 0, 10u * 1024u * 1024u) == 0);
    vlink_mp_set_mode(&mp, VLINK_MP_REDUNDANT);
    CHECK(vlink_mp_select(&mp, 128, ids, 4) == 2 && ids[0] == 1 && ids[1] == 2);

    vlink_mp_dedup dd;
    vlink_mp_dedup_init(&dd);
    CHECK(vlink_mp_dedup_accept(&dd, 0xfffffffeu) == 1);
    CHECK(vlink_mp_dedup_accept(&dd, 0xfffffffeu) == 0); /* Duplicate */
    CHECK(vlink_mp_dedup_accept(&dd, 1u) == 1);          /* 32-bit wraparound fresh! */
    CHECK(vlink_mp_dedup_accept(&dd, 0xffffffffu) == 1); /* Out-of-order inside 256-pkt window! */
    CHECK(vlink_mp_dedup_accept(&dd, 0xffffffffu) == 0); /* Duplicate */
    /* Jump by 200 packets: seq 1 is still inside 256-pkt window -> rejected as duplicate, not stale! */
    CHECK(vlink_mp_dedup_accept(&dd, 201u) == 1);
    CHECK(vlink_mp_dedup_accept(&dd, 1u) == 0);
    CHECK(vlink_mp_dedup_accept(&dd, 150u) == 1);        /* Out-of-order 51 packets behind -> fresh! */
    /* Jump by 300 packets: seq 10 is outside 256-pkt window -> counted as stale_dropped! */
    CHECK(vlink_mp_dedup_accept(&dd, 501u) == 1);
    CHECK(vlink_mp_dedup_accept(&dd, 10u) == 0);
    CHECK(dd.delivered == 6 && dd.duplicates == 3 && dd.stale_dropped == 1);

    /* 3. ECF_STREAM: asymmetric 20ms (10MB/s) vs 52ms (10MB/s) + edge cases (est_bytes=0, bw=1, remove) */
    vlink_mp_set_mode(&mp, VLINK_MP_ECF_STREAM);
    CHECK(vlink_mp_select(&mp, 0, ids, 4) == 1 && ids[0] == 1);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 1);
    CHECK(vlink_mp_on_stream_open(&mp, 1, 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2);
    CHECK(vlink_mp_on_stream_close(&mp, 1, 1024u * 1024u) == 0);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 1);
    vlink_mp_remove_path(&mp, 1);
    CHECK(vlink_mp_select(&mp, 65536, ids, 4) == 1 && ids[0] == 2);

    /* 4. 8-path capacity + runtime vlink_mp_configure + size-aware routing (4KB -> low-RTT, 2MB -> high-BW) */
    vlink_mp_init(&mp, VLINK_MP_ECF_STREAM);
    vlink_mp_configure(&mp, 200u, 300u, 3u);
    CHECK(mp.max_loss_permille == 200u && mp.failover_rtt_ms == 300u && mp.promote_threshold == 3u);
    /* Register 8 distinct lanes (e.g. direct + ali-cn + aws2 + la + 4 crawler workers) */
    CHECK(vlink_mp_update_path(&mp, 1, 2, 1, 25, 0, 500000ULL) == 0);      /* ali-cn: 25ms, 500KB/s */
    CHECK(vlink_mp_update_path(&mp, 2, 2, 1, 80, 0, 10000000ULL) == 0);    /* aws2:   80ms, 10MB/s */
    for (uint32_t pid = 3; pid <= 8; ++pid) {
        CHECK(vlink_mp_update_path(&mp, pid, 3, 1, 150 + pid * 10, 0, 2000000ULL) == 0);
    }
    CHECK(vlink_mp_update_path(&mp, 9, 3, 1, 10, 0, 1000000ULL) == -1);    /* 9th lane rejected cleanly */
    /* Small 4KB API request finishes faster on 25ms ali-cn (25 + 8 = 33ms < 80ms) */
    CHECK(vlink_mp_select(&mp, 4096, ids, VLINK_MP_MAX_PATHS) == 1 && ids[0] == 1);
    /* Large 2MB media segment finishes faster on 10MB/s aws2 (80 + 200 = 280ms << 25 + 4000ms) */
    CHECK(vlink_mp_select(&mp, 2u * 1024u * 1024u, ids, VLINK_MP_MAX_PATHS) == 1 && ids[0] == 2);

    printf("[PASS] test_multipath_bonding_module (8-path, vlink_mp_configure, size-aware ECF_STREAM, epoch hysteresis, 256-pkt dedup)\n");
}

typedef struct {
    int count;
    uint16_t last_flow;
    uint16_t last_port;
    size_t last_len;
} udpfwd_test_st;

static void on_udpfwd_rx(void *ctx, uint16_t fid, uint16_t port, uint8_t flags, uint8_t dscp,
                         const uint8_t *payload, size_t len) {
    (void)flags; (void)dscp; (void)payload;
    udpfwd_test_st *st = (udpfwd_test_st *)ctx;
    st->count++;
    st->last_flow = fid;
    st->last_port = port;
    st->last_len = len;
}

static void test_bbr_udpfwd_shortcode_modules(void) {
    /* 1. BBRv2 congestion controller: STARTUP -> DRAIN -> PROBE_BW, tolerates 1.5% loss, bounds on 5% loss, PROBE_RTT */
    vlink_bbr bbr;
    vlink_bbr_init(&bbr, 1200, 1000);
    CHECK(bbr.state == VLINK_BBR_STARTUP);
    /* Feed 10 MiB/s delivery samples with 1.5% (15 permille <= 20) stray random loss -> NO inflight_hi cut! */
    for (int i = 0; i < 6; ++i) {
        vlink_bbr_on_ack(&bbr, 200u * 1024u, 20, 20, 200u * 1024u, 15, 0, 1000ULL + (uint64_t)(i + 1) * 20ULL);
    }
    CHECK(bbr.inflight_hi == 0u);
    CHECK(bbr.state == VLINK_BBR_DRAIN || bbr.state == VLINK_BBR_PROBE_BW);
    CHECK(vlink_bbr_pacing_rate(&bbr) >= 3u * 1024u * 1024u);
    /* Drain down to BDP -> enters PROBE_BW */
    vlink_bbr_on_ack(&bbr, 100u * 1024u, 20, 20, 150u * 1024u, 0, 0, 1200);
    CHECK(bbr.state == VLINK_BBR_PROBE_BW);
    /* Genuine 5% congestion loss -> sets gentle 0.7x inflight_hi instead of halving */
    vlink_bbr_on_ack(&bbr, 100u * 1024u, 20, 25, 300u * 1024u, 50, 0, 1240);
    CHECK(bbr.inflight_hi > 0u);
    /* 10s without fresh min_rtt -> enters drained PROBE_RTT (4*MSS) then returns to PROBE_BW */
    vlink_bbr_on_ack(&bbr, 50u * 1024u, 20, 35, 4u * 1200u, 0, 0, 12000);
    CHECK(bbr.state == VLINK_BBR_PROBE_RTT && vlink_bbr_cwnd(&bbr) == 4u * 1200u);
    vlink_bbr_on_ack(&bbr, 50u * 1024u, 20, 22, 4u * 1200u, 0, 0, 12250);
    CHECK(bbr.state == VLINK_BBR_PROBE_BW);

    /* 2. UDP port forwarding over Lane R (`0xB0..0xBF`, default-deny allowlist + 64-flow NAT) */
    udpfwd_test_st ust = {0};
    vlink_udpfwd uf;
    vlink_udpfwd_init(&uf, on_udpfwd_rx, &ust);
    CHECK(!vlink_udpfwd_port_allowed(&uf, 53));   /* Default-deny DNS SSRF! */
    CHECK(!vlink_udpfwd_port_allowed(&uf, 3389));
    CHECK(vlink_udpfwd_allow_port(&uf, 3389) == 0);            /* Native RDP-UDP */
    CHECK(vlink_udpfwd_allow_range(&uf, 47998, 48010) == 0);   /* High-fps media streaming UDP */
    CHECK(vlink_udpfwd_port_allowed(&uf, 3389) && vlink_udpfwd_port_allowed(&uf, 47999) && !vlink_udpfwd_port_allowed(&uf, 53));

    const uint8_t client_tag[6] = {127, 0, 0, 1, 0xca, 0xfe};
    uint16_t fid = 0, fid2 = 0;
    CHECK(vlink_udpfwd_bind_flow(&uf, client_tag, 6, 53, 1000, &fid) == -1); /* Denied port rejected */
    CHECK(vlink_udpfwd_bind_flow(&uf, client_tag, 6, 3389, 1000, &fid) == 0 && fid != 0);
    CHECK(vlink_udpfwd_bind_flow(&uf, client_tag, 6, 3389, 2000, &fid2) == 0 && fid2 == fid); /* Reuse! */

    vlink_ext_registry reg;
    vlink_ext_registry_init(&reg);
    CHECK(vlink_udpfwd_register(&reg, &uf) == 0);
    uint8_t wire[64];
    int wn = vlink_udpfwd_encode(fid, 3389, 0, 46, (const uint8_t *)"RDPUDP", 6, wire, sizeof wire);
    CHECK(wn == (int)(VLINK_UDPFWD_HDR_LEN + 6u));
    CHECK(vlink_ext_dispatch(&reg, VLINK_UDPFWD_CAP_BIT, VLINK_UDPFWD_MSG_DATA, wire, (size_t)wn) == 0);
    CHECK(ust.count == 1 && ust.last_flow == fid && ust.last_port == 3389 && ust.last_len == 6);
    /* Blocked port 53 over wire MUST be denied & counted; forged REPLY with wrong port MUST be denied! */
    wn = vlink_udpfwd_encode(fid, 53, 0, 0, (const uint8_t *)"DNS", 3, wire, sizeof wire);
    CHECK(vlink_ext_dispatch(&reg, VLINK_UDPFWD_CAP_BIT, VLINK_UDPFWD_MSG_DATA, wire, (size_t)wn) != 0);
    wn = vlink_udpfwd_encode(fid, 47999, VLINK_UDPFWD_FLAG_REPLY, 0, (const uint8_t *)"INJ", 3, wire, sizeof wire);
    CHECK(vlink_ext_dispatch(&reg, VLINK_UDPFWD_CAP_BIT, VLINK_UDPFWD_MSG_DATA, wire, (size_t)wn) != 0);
    CHECK(vlink_ext_dispatch(&reg, VLINK_UDPFWD_CAP_BIT, VLINK_UDPFWD_MSG_CLOSE, NULL, 2) != 0);
    CHECK(uf.rx_denied == 2 && ust.count == 1);

    /* 3. Ephemeral short-code pairing: 6-digit & 8-char Crockford Base32, typo-normalization, 3-try auto-burn */
    uint8_t host_id[32], ent[16], salt[16], good_psk[32], bad_psk[32];
    memset(host_id, 0x42, sizeof host_id);
    for (int i = 0; i < 16; ++i) { ent[i] = (uint8_t)(0x11 + i * 7); salt[i] = (uint8_t)(0xa0 + i); }
    vlink_sc_ticket tk;
    char code[VLINK_SC_CODE_MAX];
    CHECK(vlink_sc_create(&tk, VLINK_SC_BASE32_8, host_id, ent, salt, 1000, 120000, code, sizeof code) == 0);
    CHECK(strlen(code) == 9 && code[4] == '-');
    /* Verify case-insensitive + space-tolerant derivation matches ticket PSK & single-use consumes it */
    CHECK(vlink_sc_derive_psk(code, VLINK_SC_BASE32_8, host_id, salt, good_psk) == 0);
    CHECK(vlink_sc_verify_and_consume(&tk, good_psk, 5000) == 0);
    CHECK(!tk.active);
    CHECK(vlink_sc_verify_and_consume(&tk, good_psk, 5001) == -1); /* Replay rejected! */

    /* 6-digit code brute-force lockout: 3 failed guesses auto-burn ticket permanently! */
    CHECK(vlink_sc_create(&tk, VLINK_SC_DIGITS_6, host_id, ent, salt, 1000, 120000, code, sizeof code) == 0);
    CHECK(strlen(code) == 7 && code[3] == '-');
    CHECK(vlink_sc_derive_psk(code, VLINK_SC_DIGITS_6, host_id, salt, good_psk) == 0);
    memset(bad_psk, 0x99, sizeof bad_psk);
    CHECK(vlink_sc_verify_and_consume(&tk, bad_psk, 2000) == -1 && tk.active);
    CHECK(vlink_sc_verify_and_consume(&tk, bad_psk, 2100) == -1 && tk.active);
    CHECK(vlink_sc_verify_and_consume(&tk, bad_psk, 2200) == -1 && !tk.active); /* Auto-burned on 3rd failure! */
    CHECK(vlink_sc_verify_and_consume(&tk, good_psk, 2300) == -1);              /* Even real PSK rejected after burn! */

    printf("[PASS] test_bbr_udpfwd_shortcode_modules (BBRv2 4-state+2%% loss tolerance, Lane-R UDP fwd allowlist/NAT, short-code Crockford+3-try burn)\n");
}

static void test_udp_cookie_module(void) {
    uint8_t secret[32];
    memset(secret, 0x3c, sizeof secret);
    uint8_t ip6[16] = {0x24, 0x06, 0xda, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t spoofed[16] = {0x24, 0x06, 0xda, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    uint8_t cookie[VLINK_COOKIE_LEN];

    CHECK(vlink_cookie_mint(secret, 1000, ip6, 16, 45678, cookie) == 0);
    CHECK(vlink_cookie_verify(secret, 1005, ip6, 16, 45678, cookie) == 0);  /* Same epoch */
    CHECK(vlink_cookie_verify(secret, 1030, ip6, 16, 45678, cookie) == 0);  /* Adjacent previous epoch */
    CHECK(vlink_cookie_verify(secret, 1070, ip6, 16, 45678, cookie) == -1); /* Expired (>2 epochs) */
    CHECK(vlink_cookie_verify(secret, 1005, spoofed, 16, 45678, cookie) == -1); /* Spoofed src IP */
    CHECK(vlink_cookie_verify(secret, 1005, ip6, 16, 45679, cookie) == -1);     /* Wrong src port */
    printf("[PASS] test_udp_cookie_module\n");
}

/* Compile-time C/Rust ABI layout lock (ensures C headers and Rust #[repr(C)] never drift) */
_Static_assert(sizeof(vlink_shm_ring_hdr) == 256, "vlink_shm_ring_hdr must stay 256B (128B cache-line split)");
_Static_assert(sizeof(vlink_lan_ratelimit) == 32, "vlink_lan_ratelimit ABI size");
_Static_assert(sizeof(vlink_media_telemetry) == 24, "vlink_media_telemetry ABI size");
_Static_assert(sizeof(vlink_media_frame_meta) == 40, "vlink_media_frame_meta ABI size");
_Static_assert(sizeof(vlink_input_guard) == 40, "vlink_input_guard ABI size");
_Static_assert(sizeof(vlink_rt_pointer) == 32, "vlink_rt_pointer ABI size");

static void *stun_echo_thread(void *arg) {
    int fd = *(int *)arg;
    uint8_t buf[64];
    struct sockaddr_in cli;
    socklen_t clen = sizeof cli;
    ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&cli, &clen);
    if (n == 20 && buf[0] == 0x00u && buf[1] == 0x01u) {
        uint8_t resp[20];
        resp[0] = 0x01u; resp[1] = 0x01u;
        resp[2] = 0x00u; resp[3] = 0x00u;
        memcpy(resp + 4, buf + 4, 16u);
        (void)sendto(fd, resp, sizeof resp, 0, (struct sockaddr *)&cli, clen);
    }
    return NULL;
}

static void test_endpoint_probe_module(void) {
    /* 1. Pure cross-platform validators */
    CHECK(vlink_ep_is_private_lan_ipv4("10.0.0.1") == 1);
    CHECK(vlink_ep_is_private_lan_ipv4("172.16.5.9") == 1);
    CHECK(vlink_ep_is_private_lan_ipv4("192.168.1.42") == 1);
    CHECK(vlink_ep_is_private_lan_ipv4("127.0.0.1") == 1);
    CHECK(vlink_ep_is_private_lan_ipv4("198.18.0.1") == 0);   /* Fake-IP rejected */
    CHECK(vlink_ep_is_private_lan_ipv4("203.0.113.10") == 0); /* TEST-NET-3 is not private */
    CHECK(vlink_ep_is_private_lan_ipv4("010.0.0.1") == 0);    /* Leading zero rejected */
    CHECK(vlink_ep_is_private_lan_ipv4("192.168.1.256") == 0);

    CHECK(vlink_ep_is_safe_host("nas.local") == 1);
    CHECK(vlink_ep_is_safe_host("relay-01.example.net") == 1);
    CHECK(vlink_ep_is_safe_host("") == 0);
    CHECK(vlink_ep_is_safe_host("bad host") == 0);
    CHECK(vlink_ep_is_safe_host("bad/path") == 0);

    CHECK(vlink_ep_is_valid_pin("042918") == 1);
    CHECK(vlink_ep_is_valid_pin("12345") == 0);
    CHECK(vlink_ep_is_valid_pin("1234567") == 0);
    CHECK(vlink_ep_is_valid_pin("12a456") == 0);

    /* 2. STUN Binding Request/Response validation */
    const uint8_t txid[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    uint8_t req[20], resp[20], bad_txid[12] = {0};
    CHECK(vlink_ep_probe_build_stun_req(req, txid) == 0);
    CHECK(req[0] == 0x00u && req[1] == 0x01u);
    memcpy(resp, req, 20u);
    resp[0] = 0x01u; resp[1] = 0x01u;
    CHECK(vlink_ep_probe_validate_stun_resp(resp, sizeof resp, txid) == 1);
    CHECK(vlink_ep_probe_validate_stun_resp(resp, sizeof resp, bad_txid) == 0);
    CHECK(vlink_ep_probe_validate_stun_resp(resp, 19u, txid) == 0);
    resp[2] = 0x00u; resp[3] = 0x04u; /* length mismatch */
    CHECK(vlink_ep_probe_validate_stun_resp(resp, sizeof resp, txid) == 0);

    /* 3. Invalid host/port returns unreachable with trusted == 0 */
    vlink_ep_probe_result r;
    CHECK(vlink_ep_probe_host("", 17033, 500, &r) == 0 && r.kind == VLINK_EP_PROBE_UNREACHABLE && r.trusted == 0);
    CHECK(vlink_ep_probe_host("127.0.0.1", 0, 500, &r) == 0 && r.kind == VLINK_EP_PROBE_UNREACHABLE && r.trusted == 0);
    CHECK(vlink_ep_probe_host("127.0.0.1", 17033, 500, NULL) == -1);

    /* 4. Loopback TCP reachability check -> TCP_REACHABLE, trusted == 0 */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof addr) == 0);
    CHECK(listen(lfd, 2) == 0);
    socklen_t alen = sizeof addr;
    CHECK(getsockname(lfd, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t tcp_port = ntohs(addr.sin_port);
    CHECK(vlink_ep_probe_host("127.0.0.1", tcp_port, 500, &r) == 0);
    CHECK(r.kind == VLINK_EP_PROBE_TCP_REACHABLE && r.trusted == 0);
    close(lfd);

    /* 5. Loopback STUN responder check -> STUN_SERVER, trusted == 0 */
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(ufd >= 0);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(ufd, (struct sockaddr *)&addr, sizeof addr) == 0);
    alen = sizeof addr;
    CHECK(getsockname(ufd, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t udp_port = ntohs(addr.sin_port);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, stun_echo_thread, &ufd) == 0);
    CHECK(vlink_ep_probe_host("127.0.0.1", udp_port, 500, &r) == 0);
    CHECK(r.kind == VLINK_EP_PROBE_STUN_SERVER && r.trusted == 0);
    pthread_join(th, NULL);
    close(ufd);

    printf("[PASS] test_endpoint_probe_module (validators + STUN + TCP/STUN loopback, trusted==0)\n");
}

int main(void) {
    test_phys_if_module();
    test_usbmux_module();
    test_win_amds_module();
    test_relay_probe_module();
    test_endpoint_probe_module();
    test_relay_punch_module();
    test_relay_ctl_module();
    test_relay_mesh_module();
    test_ext_registry_module();
    test_path_race_module();
    test_handoff_token_module();
    test_udp_cookie_module();
    test_rt_input_module();
    test_lan_group_module();
    test_carrier_and_media_strategy_modules();
    test_local_ipc_module();
    test_mesh_ctrl_and_socks_modules();
    test_sync_plugin_module();
    test_multipath_bonding_module();
    test_bbr_udpfwd_shortcode_modules();
    printf("ALL MODULAR EXTRA TESTS PASSED\n");
    return 0;
}
