#ifndef VLINK_POLICY_H
#define VLINK_POLICY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Path kinds, in the category order of docs/06 §2 (rank 0 is best). */
typedef enum {
    VLINK_PATH_LAN = 0,
    VLINK_PATH_IPV6 = 1,
    VLINK_PATH_P2P_WIFI = 2,
    VLINK_PATH_PUNCH = 3,
    VLINK_PATH_TCP = 4,
    VLINK_PATH_BLE = 5,
    VLINK_PATH_RELAY = 6,
    VLINK_PATH_KIND_COUNT
} vlink_path_kind;

typedef enum {
    VLINK_PATH_NEW = 0,
    VLINK_PATH_VALIDATED = 1,
    VLINK_PATH_DEGRADED = 2, /* six PTO without ACK */
    VLINK_PATH_BACKOFF = 3
} vlink_path_state;

typedef enum {
    VLINK_MODE_AUTO = 0,
    VLINK_MODE_LAN_ONLY = 1,
    VLINK_MODE_IPV6_ONLY = 2,
    VLINK_MODE_RELAY_ONLY = 3,
    VLINK_MODE_DIRECT_ONLY = 4
} vlink_path_mode;

typedef enum { VLINK_PLAN_FAILOVER = 0, VLINK_PLAN_REDUNDANT = 1, VLINK_PLAN_AGGREGATE = 2 } vlink_plan_mode;

typedef struct vlink_path {
    int used;
    int kind;
    int cost_metered;      /* 1 = metered */
    int state;
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    uint32_t loss_permille; /* 0..1000 */
    uint32_t goodput_kbps;
    uint64_t last_success_ms;
    uint64_t backoff_until_ms;
    int independence;      /* same value = same public IP/upstream */
} vlink_path;

#define VLINK_MAX_PATHS 8
#define VLINK_MAX_PREFER 8

typedef struct vlink_policy_input {
    vlink_path paths[VLINK_MAX_PATHS];
    int npaths;
    int mode;
    int pin;               /* -1 or index */
    int prefer[VLINK_MAX_PREFER]; /* indices; -1 terminated */
    int allow_metered;
    int allow_aggregate;
    int low_latency;
    int migrating;         /* inside a network-change window */
    int aggregate_gain_x100; /* measured 60 s gain, 0 = unknown */
    int current_primary;   /* -1 or index */
    uint64_t now_ms;
} vlink_policy_input;

typedef struct vlink_plan {
    int lane_path[4];      /* C, R, T, B -> path index (or -1) */
    int mode;              /* failover / redundant / aggregate */
    int redundant_lane_c;
    int aggregate_lane_b;
    char reason[256];
} vlink_plan;

/* Deterministic: same input, same plan. */
int vlink_policy_plan(const vlink_policy_input *in, vlink_plan *out);

const char *vlink_path_kind_name(int kind);
/* docs/06 §3 probe budgets. phase: 0 = connect/first packet, 1 = probe. */
uint32_t vlink_path_budget_ms(int kind, int phase);
/* docs/06 §4: 5/10/20/40/80/120 s with ±20% jitter, clamped by the success gate. */
uint64_t vlink_path_backoff_ms(int consecutive_fail, uint32_t jitter_seed);

/* One immutable candidate snapshot per race. The caller owns all I/O. */
typedef struct vlink_path_race vlink_path_race;
typedef struct vlink_path_action {
    int start;             /* candidate index, -1 if none */
    int winner;            /* validated index, -1 if none */
    unsigned cancel_mask;  /* stop these attempts before starting another */
    uint64_t deadline_ms;  /* absolute deadline of start, otherwise 0 */
    uint64_t wake_ms;      /* next timer while running; also step on completion */
} vlink_path_action;

/* Start with in->now_ms. timeout_ms limits the entire race, including backoff. */
vlink_path_race *vlink_path_race_open(const vlink_policy_input *in, uint32_t timeout_ms);
void vlink_path_race_close(vlink_path_race *race);
/* Report one completed index, or -1 for a timer. validated must only be set
 * after actual path validation. Completion at the deadline is too late.
 * Returns 0 running, 1 finished (winner == -1 if exhausted), -1 invalid.
 * A late completion for a cancelled index is ignored. Use a monotonic clock. */
int vlink_path_race_step(vlink_path_race *race, uint64_t now_ms, int completed, int validated,
                         vlink_path_action *out);

/* Relay-first + 60s background direct P2P upgrade state machine (inspired by OpenUU):
 * A relay path carries traffic immediately while background P2P probes run for up to
 * `window_ms` (default 60,000 ms). Success promotes to direct without dropping streams;
 * timeout stays calmly on relay until cooldown elapses. */
typedef enum {
    VLINK_UPGRADE_IDLE = 0,
    VLINK_UPGRADE_PROBING = 1,
    VLINK_UPGRADE_DIRECT = 2,
    VLINK_UPGRADE_STAY_RELAY = 3
} vlink_upgrade_state;

typedef struct vlink_direct_upgrade {
    int state;
    uint64_t started_ms;
    uint64_t window_ms;
    uint64_t cooldown_until_ms;
    int direct_path_id;
    int relay_path_id;
    int relay_alive;
} vlink_direct_upgrade;

void vlink_direct_upgrade_init(vlink_direct_upgrade *u, int relay_path_id, uint64_t window_ms);
/* Begin background direct probing while relay carries traffic. Returns 0 if started, -1 if in cooldown/direct. */
int vlink_direct_upgrade_start(vlink_direct_upgrade *u, uint64_t now_ms);
/* Advance timers; transitions PROBING -> STAY_RELAY on timeout. Returns current state. */
int vlink_direct_upgrade_step(vlink_direct_upgrade *u, uint64_t now_ms);
/* Promote verified direct path (makes relay expendable). Returns 0 on promotion. */
int vlink_direct_upgrade_on_direct_ready(vlink_direct_upgrade *u, int direct_path_id);
/* Report relay path failure/shutdown. Returns 1 if session survives via upgraded direct path, 0 if lost. */
int vlink_direct_upgrade_on_relay_lost(vlink_direct_upgrade *u);

/* Progressive relay pacing ramp (inspired by OpenUU):
 * On relay: 1.2 Mbps (<1.5s) -> 2.6 Mbps (1.5..3.5s) -> 4.9 Mbps (>=3.5s).
 * On direct P2P: returns 0 (uncapped). */
uint64_t vlink_relay_ramp_bps(uint64_t elapsed_ms, int is_direct);

/* Plain-language Link Check summary explaining current path, Fake-IP bypass hint, and NAT status. */
size_t vlink_path_diagnose(int path_kind, uint32_t srtt_ms, uint32_t loss_permille,
                           int fake_ip_seen, int symmetric_nat, int upgrade_state,
                           char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif
