#include <string.h>

#include "path/policy.h"
#include "test.h"

void test_policy(void);

static void add(vlink_policy_input *in, int kind, int metered, uint32_t srtt, uint32_t loss,
                uint64_t last_ok, int independence) {
    vlink_path *p = &in->paths[in->npaths];
    memset(p, 0, sizeof *p);
    p->used = 1;
    p->kind = kind;
    p->cost_metered = metered;
    p->state = VLINK_PATH_VALIDATED;
    p->srtt_ms = srtt;
    p->loss_permille = loss;
    p->last_success_ms = last_ok;
    p->goodput_kbps = 20000;
    p->independence = independence;
    in->npaths++;
}

static void base(vlink_policy_input *in) {
    memset(in, 0, sizeof *in);
    in->mode = VLINK_MODE_AUTO;
    in->pin = -1;
    in->prefer[0] = -1;
    in->now_ms = 1000;
    in->current_primary = -1;
}

static void test_ordering(void) {
    vlink_policy_input in;
    vlink_plan plan;

    base(&in);
    add(&in, VLINK_PATH_RELAY, 0, 30, 0, 900, 1);
    add(&in, VLINK_PATH_LAN, 0, 20, 0, 800, 2);
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 1); /* lan beats relay */

    /* Sticky within the best category: the LAN that last worked wins over a
     * faster LAN that never succeeded. */
    base(&in);
    add(&in, VLINK_PATH_LAN, 0, 10, 0, 0, 1);
    add(&in, VLINK_PATH_LAN, 0, 40, 0, 900, 2);
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 1);
}

static void test_metered(void) {
    vlink_policy_input in;
    vlink_plan plan;

    base(&in);
    add(&in, VLINK_PATH_LAN, 1, 10, 0, 900, 1);
    add(&in, VLINK_PATH_LAN, 0, 45, 0, 890, 2);
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 1); /* free beats faster metered */

    in.allow_metered = 1;
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 0); /* user allowed: speed wins */
}

static void test_mode_filter(void) {
    vlink_policy_input in;
    vlink_plan plan;

    base(&in);
    add(&in, VLINK_PATH_RELAY, 0, 20, 0, 900, 1);
    add(&in, VLINK_PATH_IPV6, 0, 40, 0, 800, 2);
    in.mode = VLINK_MODE_LAN_ONLY;
    CHECK(vlink_policy_plan(&in, &plan) != 0); /* nothing qualifies */

    in.mode = VLINK_MODE_DIRECT_ONLY;
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 1);
}

static void test_hysteresis(void) {
    vlink_policy_input in;
    vlink_plan plan;

    base(&in);
    add(&in, VLINK_PATH_RELAY, 0, 50, 0, 900, 1);  /* index 0 */
    add(&in, VLINK_PATH_LAN, 0, 45, 0, 800, 2);    /* index 1 */
    in.current_primary = 0;
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    /* 5 ms / 10% better: stays on the relay (needs 25 ms or 15%). */
    CHECK_EQ_U64(plan.lane_path[0], 0);

    in.paths[1].srtt_ms = 10; /* now 40 ms better */
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 1);
}

static void test_backoff(void) {
    vlink_policy_input in;
    vlink_plan plan;

    base(&in);
    add(&in, VLINK_PATH_LAN, 0, 15, 0, 900, 1);
    add(&in, VLINK_PATH_IPV6, 0, 30, 0, 890, 2);
    in.paths[0].backoff_until_ms = 5000; /* in backoff */
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 1); /* fall to the healthy one */
}

static void test_multipath_gates(void) {
    vlink_policy_input in;
    vlink_plan plan;

    base(&in);
    add(&in, VLINK_PATH_LAN, 0, 10, 10, 900, 1);
    add(&in, VLINK_PATH_IPV6, 0, 20, 10, 890, 2);
    in.low_latency = 1;
    in.paths[0].loss_permille = 80; /* > 5%: C gets redundancy */
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.mode, VLINK_PLAN_REDUNDANT);
    CHECK_EQ_U64(plan.redundant_lane_c, 1);

    /* An unproven (NEW) path must never be chosen over a validated one. */
    base(&in);
    add(&in, VLINK_PATH_LAN, 0, 10, 0, 0, 1);
    in.paths[0].state = VLINK_PATH_NEW;
    add(&in, VLINK_PATH_RELAY, 0, 60, 0, 900, 2);
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.lane_path[0], 1);

    /* Aggregate needs consent, independence, quality and measured gain. */
    base(&in);
    add(&in, VLINK_PATH_LAN, 0, 20, 5, 900, 1);
    add(&in, VLINK_PATH_IPV6, 0, 30, 5, 890, 1); /* same public IP */
    in.allow_aggregate = 1;
    in.aggregate_gain_x100 = 150;
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK(plan.mode != VLINK_PLAN_AGGREGATE);

    in.paths[1].independence = 2; /* independent */
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK_EQ_U64(plan.mode, VLINK_PLAN_AGGREGATE);
    CHECK_EQ_U64(plan.lane_path[3], 1);

    in.aggregate_gain_x100 = 110; /* not worth it */
    CHECK(vlink_policy_plan(&in, &plan) == 0);
    CHECK(plan.mode != VLINK_PLAN_AGGREGATE);
}

static void test_timeouts(void) {
    CHECK_EQ_U64(vlink_path_budget_ms(VLINK_PATH_LAN, 0), 1200);
    CHECK_EQ_U64(vlink_path_budget_ms(VLINK_PATH_LAN, 1), 400);
    CHECK_EQ_U64(vlink_path_budget_ms(VLINK_PATH_RELAY, 0), 8000);
    /* Backoff: 5 s first, 120 s max, and jitter stays within ±20%. */
    CHECK_EQ_U64(vlink_path_backoff_ms(1, 20), 5000);
    CHECK_EQ_U64(vlink_path_backoff_ms(6, 20), 120000);
    CHECK_EQ_U64(vlink_path_backoff_ms(99, 20), 120000);
    CHECK(vlink_path_backoff_ms(1, 0) >= 4000);
    CHECK(vlink_path_backoff_ms(1, 40) <= 6000);
}

static void test_race(void) {
    vlink_policy_input in;
    vlink_path_action a;
    base(&in);
    for (int i = 0; i < 6; i++) add(&in, VLINK_PATH_LAN, 0, 10 + i, 0, 0, i);
    vlink_path_race *r = vlink_path_race_open(&in, 4000);
    CHECK(r != NULL);
    if (!r) return;
    in.paths[0].used = 0; /* snapshot must not borrow input */
    CHECK(vlink_path_race_step(r, 1000, 0, 1, &a) == -1);
    for (int i = 0; i < 4; i++) {
        uint64_t now = 1000 + i * 250;
        CHECK(!vlink_path_race_step(r, now, -1, 0, &a));
        CHECK(a.start == i && !a.cancel_mask && a.deadline_ms == now + 1200);
        CHECK(a.wake_ms == (i == 3 ? 2200 : now + 250));
        CHECK(!vlink_path_race_step(r, now + 249, -1, 0, &a) && a.start == -1);
    }
    CHECK(!vlink_path_race_step(r, 2000, -1, 0, &a) && a.start == -1);
    CHECK(!vlink_path_race_step(r, 2200, -1, 0, &a) && a.start == 4 && a.cancel_mask == 1);
    CHECK(!vlink_path_race_step(r, 2201, 0, 1, &a) && a.winner == -1);
    CHECK(vlink_path_race_step(r, 2202, 2, 1, &a) == 1 && a.winner == 2 && a.cancel_mask == 26);
    CHECK(vlink_path_race_step(r, 2203, 1, 1, &a) == 1 && a.winner == 2 && !a.cancel_mask);
    vlink_path_race_close(r);

    base(&in);
    add(&in, VLINK_PATH_RELAY, 0, 1, 0, 999, 1);
    add(&in, VLINK_PATH_LAN, 1, 10, 0, 0, 2);
    add(&in, VLINK_PATH_IPV6, 0, 30, 0, 0, 3);
    in.mode = VLINK_MODE_DIRECT_ONLY;
    in.pin = 0;
    in.paths[1].backoff_until_ms = 1700;
    in.paths[2].state = VLINK_PATH_NEW;
    r = vlink_path_race_open(&in, 900);
    CHECK(!vlink_path_race_step(r, 1000, -1, 0, &a) && a.start == 2 && a.deadline_ms == 1900);
    CHECK(vlink_path_race_step(r, 999, -1, 0, &a) == -1);
    CHECK(!vlink_path_race_step(r, 1010, 2, 0, &a) && a.wake_ms == 1700 && a.start == -1);
    CHECK(!vlink_path_race_step(r, 1700, -1, 0, &a) && a.start == 1);
    CHECK(vlink_path_race_step(r, 1900, 1, 1, &a) == 1 && a.winner == -1);
    vlink_path_race_close(r);
    in.now_ms = UINT64_MAX - 10;
    CHECK(!vlink_path_race_open(&in, 11));
    r = vlink_path_race_open(&in, 10);
    CHECK(!vlink_path_race_step(r, in.now_ms, -1, 0, &a) && a.wake_ms == UINT64_MAX);
    CHECK(vlink_path_race_step(r, UINT64_MAX, -1, 0, &a) == 1 && a.cancel_mask == 4);
    vlink_path_race_close(r);
}

static void test_final_primary(void) {
    vlink_policy_input in;
    vlink_plan plan;
    base(&in);
    add(&in, VLINK_PATH_LAN, 0, 28, 0, 0, 1);
    add(&in, VLINK_PATH_IPV6, 0, 30, 0, 0, 2);
    in.current_primary = 1;
    in.allow_aggregate = 1;
    in.aggregate_gain_x100 = 130;
    CHECK(!vlink_policy_plan(&in, &plan) && plan.lane_path[0] == 1 && plan.lane_path[3] == 0);
    in.paths[0].cost_metered = 1;
    in.paths[1].rttvar_ms = 80;
    in.low_latency = 1;
    CHECK(!vlink_policy_plan(&in, &plan) && plan.mode == VLINK_PLAN_FAILOVER);
    in.migrating = 1;
    CHECK(!vlink_policy_plan(&in, &plan) && plan.mode == VLINK_PLAN_REDUNDANT);
    in.npaths = VLINK_MAX_PATHS + 1;
    CHECK(vlink_policy_plan(&in, &plan) == -1 && !vlink_path_race_open(&in, 100));
}

static void test_direct_upgrade_and_relay_ramp(void) {
    /* 1. Relay-first -> background upgrade -> kill relay -> session survives on direct */
    vlink_direct_upgrade u;
    vlink_direct_upgrade_init(&u, 0, 60000);
    CHECK(u.state == VLINK_UPGRADE_IDLE && u.relay_alive == 1);
    CHECK(vlink_direct_upgrade_start(&u, 1000) == 0);
    CHECK(vlink_direct_upgrade_step(&u, 25000) == VLINK_UPGRADE_PROBING);
    CHECK(vlink_direct_upgrade_on_direct_ready(&u, 1) == 0);
    CHECK(u.state == VLINK_UPGRADE_DIRECT);
    /* Killing relay after direct upgrade must keep session alive (returns 1) */
    CHECK(vlink_direct_upgrade_on_relay_lost(&u) == 1);
    CHECK(u.relay_alive == 0);

    /* 2. 60s timeout stays on relay with 30s cooldown */
    vlink_direct_upgrade u2;
    vlink_direct_upgrade_init(&u2, 0, 60000);
    CHECK(vlink_direct_upgrade_start(&u2, 1000) == 0);
    CHECK(vlink_direct_upgrade_step(&u2, 61000) == VLINK_UPGRADE_STAY_RELAY);
    CHECK(vlink_direct_upgrade_start(&u2, 70000) == -1); /* in cooldown */
    CHECK(vlink_direct_upgrade_start(&u2, 91000) == 0);  /* cooldown elapsed */
    CHECK(vlink_direct_upgrade_on_relay_lost(&u2) == 0); /* no direct yet -> lost */

    /* 3. Progressive relay ramp */
    CHECK(vlink_relay_ramp_bps(0, 0) == 1200000u);
    CHECK(vlink_relay_ramp_bps(1499, 0) == 1200000u);
    CHECK(vlink_relay_ramp_bps(1500, 0) == 2600000u);
    CHECK(vlink_relay_ramp_bps(3500, 0) == 4900000u);
    CHECK(vlink_relay_ramp_bps(500, 1) == 0u);

    /* 4. Plain-language Link Check summary */
    char diag[256];
    size_t n = vlink_path_diagnose(VLINK_PATH_RELAY, 138, 15, 1, 0, VLINK_UPGRADE_PROBING, diag, sizeof diag);
    CHECK(n > 0 && strstr(diag, "Fake-IP") != NULL);
    n = vlink_path_diagnose(VLINK_PATH_PUNCH, 32, 0, 0, 0, VLINK_UPGRADE_DIRECT, diag, sizeof diag);
    CHECK(n > 0 && strstr(diag, "upgraded to direct P2P") != NULL);
}

void test_policy(void) {
    test_race();
    test_final_primary();
    test_ordering();
    test_metered();
    test_mode_filter();
    test_hysteresis();
    test_backoff();
    test_multipath_gates();
    test_timeouts();
    test_direct_upgrade_and_relay_ramp();
}
