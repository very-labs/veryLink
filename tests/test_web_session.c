#include "vlink_web_session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "line %d: CHECK failed: %s\n", __LINE__, #cond);                       \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

static void run_handshake(vlink_web_session *a, vlink_web_session *b) {
    uint8_t f1[256], f2[256], f3[256];
    size_t n1 = 0, n2 = 0, n3 = 0, n4 = 0;
    CHECK(vlink_web_session_write_hs1(a, f1, sizeof(f1), &n1) == VLINK_WEB_OK);
    CHECK(vlink_web_session_feed_handshake(b, f1, n1, f2, sizeof(f2), &n2) == VLINK_WEB_OK);
    CHECK(vlink_web_session_feed_handshake(a, f2, n2, f3, sizeof(f3), &n3) == VLINK_WEB_OK);
    CHECK(vlink_web_session_feed_handshake(b, f3, n3, NULL, 0, &n4) == VLINK_WEB_OK);
    CHECK(n4 == 0);
    CHECK(vlink_web_session_is_ready(a) == 1);
    CHECK(vlink_web_session_is_ready(b) == 1);
}

int main(void) {
    uint8_t priv_a[32], priv_b[32], psk[32], eph_a[32], eph_b[32];
    uint8_t pub_a[32], pub_b[32], got_pub[32];
    vlink_web_session_options oa, ob;
    vlink_web_session *a = NULL, *b = NULL, *bad = NULL;
    uint8_t *frame = NULL, *payload = NULL, *out = NULL;
    size_t flen = 0, olen = 0;
    uint8_t lane = 0, msg_type = 0;

    memset(priv_a, 0x11, 32);
    memset(priv_b, 0x33, 32);
    memset(psk, 0x99, 32);
    memset(eph_a, 0x41, 32);
    memset(eph_b, 0x52, 32);

    /* Unauthenticated session rejected unless opted out. */
    memset(&oa, 0, sizeof(oa));
    oa.initiator = 1;
    oa.static_priv = priv_a;
    CHECK(vlink_web_session_create(&oa, &bad) == VLINK_WEB_ERR_AUTH_PIN);
    CHECK(bad == NULL);

    /* Extract static public keys via temporary creation. */
    memset(&oa, 0, sizeof(oa));
    oa.initiator = 1;
    oa.static_priv = priv_a;
    oa.ephemeral_priv = eph_a;
    oa.psk = psk;
    CHECK(vlink_web_session_create(&oa, &a) == VLINK_WEB_OK);
    CHECK(vlink_web_session_local_pub(a, pub_a) == VLINK_WEB_OK);
    vlink_web_session_destroy(a);

    memset(&ob, 0, sizeof(ob));
    ob.initiator = 0;
    ob.static_priv = priv_b;
    ob.ephemeral_priv = eph_b;
    ob.psk = psk;
    CHECK(vlink_web_session_create(&ob, &b) == VLINK_WEB_OK);
    CHECK(vlink_web_session_local_pub(b, pub_b) == VLINK_WEB_OK);
    vlink_web_session_destroy(b);

    /* Valid pinned handshake. */
    oa.expected_peer_pub = pub_b;
    ob.expected_peer_pub = pub_a;
    CHECK(vlink_web_session_create(&oa, &a) == VLINK_WEB_OK);
    CHECK(vlink_web_session_create(&ob, &b) == VLINK_WEB_OK);
    run_handshake(a, b);
    CHECK(vlink_web_session_remote_pub(a, got_pub) == VLINK_WEB_OK);
    CHECK(memcmp(got_pub, pub_b, 32) == 0);
    CHECK(vlink_web_session_remote_pub(b, got_pub) == VLINK_WEB_OK);
    CHECK(memcmp(got_pub, pub_a, 32) == 0);

    /* Bidirectional message, replay rejection, and AAD tamper check. */
    frame = (uint8_t *)malloc(VLINK_WEB_MAX_FRAME + 16u);
    payload = (uint8_t *)malloc(VLINK_WEB_MAX_PAYLOAD + 16u);
    out = (uint8_t *)malloc(VLINK_WEB_MAX_PAYLOAD + 16u);
    CHECK(frame && payload && out);

    memcpy(payload, "hello-web-c", 11);
    CHECK(vlink_web_session_seal(a, 0x01, 0x42, payload, 11, frame, VLINK_WEB_MAX_FRAME, &flen) ==
          VLINK_WEB_OK);
    CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                 &olen) == VLINK_WEB_OK);
    CHECK(lane == 0x01 && msg_type == 0x42 && olen == 11 && memcmp(out, "hello-web-c", 11) == 0);

    /* Replay of nonce=0 must be rejected. */
    CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                 &olen) == VLINK_WEB_ERR_REPLAY);

    /* Tampering header byte must fail AEAD without advancing replay window. */
    CHECK(vlink_web_session_seal(a, 0x02, 0x43, payload, 11, frame, VLINK_WEB_MAX_FRAME, &flen) ==
          VLINK_WEB_OK);
    frame[7] ^= 0x01u;
    CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                 &olen) == VLINK_WEB_ERR_CRYPTO);
    frame[7] ^= 0x01u;
    CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                 &olen) == VLINK_WEB_OK);

    /* Max payload round-trip and +1 limit rejection. */
    memset(payload, 0x5a, VLINK_WEB_MAX_PAYLOAD + 1u);
    CHECK(vlink_web_session_seal(a, 0x01, 0x7f, payload, VLINK_WEB_MAX_PAYLOAD + 1u, frame,
                                 VLINK_WEB_MAX_FRAME + 16u, &flen) == VLINK_WEB_ERR_FRAME_LIMIT);
    CHECK(vlink_web_session_seal(a, 0x01, 0x7f, payload, VLINK_WEB_MAX_PAYLOAD, frame,
                                 VLINK_WEB_MAX_FRAME, &flen) == VLINK_WEB_OK);
    CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                 &olen) == VLINK_WEB_OK);
    CHECK(olen == VLINK_WEB_MAX_PAYLOAD && memcmp(out, payload, VLINK_WEB_MAX_PAYLOAD) == 0);

    /* Close semantics. */
    vlink_web_session_close(a);
    CHECK(vlink_web_session_is_closed(a) == 1 && vlink_web_session_is_ready(a) == 0);
    CHECK(vlink_web_session_seal(a, 0x01, 0x01, payload, 1, frame, VLINK_WEB_MAX_FRAME, &flen) ==
          VLINK_WEB_ERR_CLOSED);

    vlink_web_session_destroy(a);
    vlink_web_session_destroy(b);

    /* Wrong pin rejected during handshake. */
    {
        uint8_t wrong_pub[32];
        uint8_t f1[256], f2[256], f3[256];
        size_t n1 = 0, n2 = 0, n3 = 0;
        memset(wrong_pub, 0xff, 32);
        oa.expected_peer_pub = wrong_pub;
        CHECK(vlink_web_session_create(&oa, &a) == VLINK_WEB_OK);
        CHECK(vlink_web_session_create(&ob, &b) == VLINK_WEB_OK);
        CHECK(vlink_web_session_write_hs1(a, f1, sizeof(f1), &n1) == VLINK_WEB_OK);
        CHECK(vlink_web_session_feed_handshake(b, f1, n1, f2, sizeof(f2), &n2) == VLINK_WEB_OK);
        CHECK(vlink_web_session_feed_handshake(a, f2, n2, f3, sizeof(f3), &n3) ==
              VLINK_WEB_ERR_AUTH_PIN);
        CHECK(vlink_web_session_is_closed(a) == 1);
        vlink_web_session_destroy(a);
        vlink_web_session_destroy(b);
    }

    /* L2 priority scheduler: budget cap, critical preemption, pause, and transfer cancel. */
    {
        vlink_web_sched_options sopts;
        vlink_web_sched *sched = NULL;
        vlink_web_sched_stats st;
        vlink_web_priority pop_prio = VLINK_WEB_PRIO_BULK;
        uint64_t pop_tid = 0;
        size_t drop_f = 0, drop_b = 0;
        uint8_t blk[100];

        oa.expected_peer_pub = pub_b;
        ob.expected_peer_pub = pub_a;
        CHECK(vlink_web_session_create(&oa, &a) == VLINK_WEB_OK);
        CHECK(vlink_web_session_create(&ob, &b) == VLINK_WEB_OK);
        run_handshake(a, b);

        memset(&sopts, 0, sizeof(sopts));
        sopts.ctrl_budget_bytes = 512u;
        sopts.bulk_budget_bytes = 250u;
        CHECK(vlink_web_sched_create(&sopts, &sched) == VLINK_WEB_OK);

        memset(blk, 0x31, sizeof(blk));
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_BULK, VLINK_WEB_LANE_BULK, 0x19, 1u,
                                      blk, 100u) == VLINK_WEB_OK);
        memset(blk, 0x32, sizeof(blk));
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_BULK, VLINK_WEB_LANE_BULK, 0x19, 2u,
                                      blk, 100u) == VLINK_WEB_OK);
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_BULK, VLINK_WEB_LANE_BULK, 0x19, 1u,
                                      blk, 100u) == VLINK_WEB_ERR_WOULD_BLOCK);
        CHECK(vlink_web_sched_stats_get(sched, &st) == VLINK_WEB_OK);
        CHECK(st.bulk_budget_rejections == 1u);

        /* Enqueue CRITICAL after BULK -> must pop first and record preemption. */
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_CRITICAL, VLINK_WEB_LANE_CTRL, 0x1E,
                                      0u, (const uint8_t *)"revoke", 6u) == VLINK_WEB_OK);

        /* Pause bulk: CONTROL still pops; BULK does not. */
        CHECK(vlink_web_sched_set_bulk_paused(sched, 1) == VLINK_WEB_OK);
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_CONTROL, VLINK_WEB_LANE_CTRL, 0x14,
                                      0u, (const uint8_t *)"delta", 5u) == VLINK_WEB_OK);
        CHECK(vlink_web_sched_pop_sealed(sched, a, frame, VLINK_WEB_MAX_FRAME, &flen, &pop_prio,
                                         &pop_tid) == VLINK_WEB_OK);
        CHECK(pop_prio == VLINK_WEB_PRIO_CRITICAL && pop_tid == 0u);
        CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                     &olen) == VLINK_WEB_OK);
        CHECK(lane == VLINK_WEB_LANE_CTRL && msg_type == 0x1Eu && olen == 6u &&
              memcmp(out, "revoke", 6u) == 0);

        CHECK(vlink_web_sched_pop_sealed(sched, a, frame, VLINK_WEB_MAX_FRAME, &flen, &pop_prio,
                                         &pop_tid) == VLINK_WEB_OK);
        CHECK(pop_prio == VLINK_WEB_PRIO_CONTROL);
        CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                     &olen) == VLINK_WEB_OK);
        CHECK(msg_type == 0x14u && olen == 5u && memcmp(out, "delta", 5u) == 0);

        CHECK(vlink_web_sched_has_ready(sched) == 0);
        CHECK(vlink_web_sched_pop_sealed(sched, a, frame, VLINK_WEB_MAX_FRAME, &flen, &pop_prio,
                                         &pop_tid) == VLINK_WEB_ERR_WOULD_BLOCK);

        /* Cancel tid=1 while paused, verify late enqueue rejected, resume bulk -> tid=2 intact. */
        CHECK(vlink_web_sched_cancel_transfer(sched, 1u, &drop_f, &drop_b) == VLINK_WEB_OK);
        CHECK(drop_f == 1u && drop_b == 100u);
        CHECK(vlink_web_sched_set_bulk_paused(sched, 0) == VLINK_WEB_OK);
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_BULK, VLINK_WEB_LANE_BULK, 0x19, 1u,
                                      blk, 10u) == VLINK_WEB_ERR_CANCELLED);

        /* Undersized output buffer must NOT drop head frame. */
        CHECK(vlink_web_sched_pop_sealed(sched, a, frame, 10u, &flen, &pop_prio, &pop_tid) ==
              VLINK_WEB_ERR_BUFFER_TOO_SMALL);
        CHECK(vlink_web_sched_has_ready(sched) == 1);

        CHECK(vlink_web_sched_pop_sealed(sched, a, frame, VLINK_WEB_MAX_FRAME, &flen, &pop_prio,
                                         &pop_tid) == VLINK_WEB_OK);
        CHECK(pop_prio == VLINK_WEB_PRIO_BULK && pop_tid == 2u);
        CHECK(vlink_web_session_open(b, frame, flen, &lane, &msg_type, out, VLINK_WEB_MAX_PAYLOAD,
                                     &olen) == VLINK_WEB_OK);
        CHECK(lane == VLINK_WEB_LANE_BULK && msg_type == 0x19u && olen == 100u && out[0] == 0x32u);

        CHECK(vlink_web_sched_stats_get(sched, &st) == VLINK_WEB_OK);
        CHECK(st.ctrl_preemptions == 2u);
        CHECK(st.ctrl_frames_sent == 2u && st.bulk_frames_sent == 1u);
        CHECK(st.transfers_cancelled == 1u && st.bulk_bytes_cancelled == 100u);
        CHECK(st.bulk_queued_frames == 0u && st.ctrl_queued_frames == 0u);

        for (size_t i = 0; i < VLINK_WEB_SCHED_MAX_FRAMES; ++i) {
            CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_BULK, VLINK_WEB_LANE_BULK,
                                         1, 4, NULL, 0) == VLINK_WEB_OK);
        }
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_BULK, VLINK_WEB_LANE_BULK,
                                     1, 4, NULL, 0) == VLINK_WEB_ERR_WOULD_BLOCK);
        CHECK(vlink_web_sched_enqueue(sched, VLINK_WEB_PRIO_CRITICAL, VLINK_WEB_LANE_CTRL,
                                     2, 0, NULL, 0) == VLINK_WEB_OK);
        CHECK(vlink_web_sched_cancel_transfer(sched, 4, &drop_f, &drop_b) == VLINK_WEB_OK);
        CHECK(drop_f == VLINK_WEB_SCHED_MAX_FRAMES && !drop_b);
        vlink_web_sched_destroy(sched);
        vlink_web_session_destroy(a);
        vlink_web_session_destroy(b);
    }

    free(frame);
    free(payload);
    free(out);
    printf("test_web_session OK (max_payload=%u)\n", (unsigned)VLINK_WEB_MAX_PAYLOAD);
    return 0;
}
