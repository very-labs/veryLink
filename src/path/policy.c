#include "path/policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *vlink_path_kind_name(int kind) {
    switch (kind) {
    case VLINK_PATH_LAN: return "lan";
    case VLINK_PATH_IPV6: return "ipv6";
    case VLINK_PATH_P2P_WIFI: return "p2p-wifi";
    case VLINK_PATH_PUNCH: return "punch";
    case VLINK_PATH_TCP: return "tcp";
    case VLINK_PATH_BLE: return "ble";
    case VLINK_PATH_RELAY: return "relay";
    default: return "?";
    }
}

uint32_t vlink_path_budget_ms(int kind, int phase) {
    static const uint32_t connect_ms[VLINK_PATH_KIND_COUNT] = {1200, 2000, 6000, 3000,
                                                               1500, 6000, 8000};
    static const uint32_t probe_ms[VLINK_PATH_KIND_COUNT] = {400, 600, 0, 800, 0, 0, 1000};
    if (kind < 0 || kind >= VLINK_PATH_KIND_COUNT) return 0;
    return phase == 1 ? probe_ms[kind] : connect_ms[kind];
}

uint64_t vlink_path_backoff_ms(int consecutive_fail, uint32_t jitter_seed) {
    static const uint32_t base[6] = {5000, 10000, 20000, 40000, 80000, 120000};
    uint32_t v;
    int64_t jitter;
    if (consecutive_fail <= 0) return 0;
    v = base[consecutive_fail > 6 ? 5 : consecutive_fail - 1];
    /* ±20%, deterministic on the caller's seed (docs/06 §4). */
    jitter = (int64_t)v * ((int)(jitter_seed % 41) - 20) / 100;
    return (uint64_t)((int64_t)v + jitter);
}

static int kind_rank(int kind) { return kind; }

static int passes_mode(const vlink_path *p, int mode) {
    switch (mode) {
    case VLINK_MODE_LAN_ONLY: return p->kind == VLINK_PATH_LAN;
    case VLINK_MODE_IPV6_ONLY: return p->kind == VLINK_PATH_IPV6;
    case VLINK_MODE_RELAY_ONLY: return p->kind == VLINK_PATH_RELAY;
    case VLINK_MODE_DIRECT_ONLY: return p->kind != VLINK_PATH_RELAY;
    default: return 1;
    }
}

static int preferred(const vlink_policy_input *in, int idx) {
    int i;
    for (i = 0; i < VLINK_MAX_PREFER; i++) {
        if (in->prefer[i] < 0) break;
        if (in->prefer[i] == idx) return 1;
    }
    return 0;
}

static int64_t score_q16(const vlink_policy_input *in, const vlink_path *p) {
    /* score = w1/RTT + w2*(1-loss) + w3*goodput - w4*cost - w5*backoff. */
    int64_t s = 0;
    uint32_t rtt = p->srtt_ms ? p->srtt_ms : 200;
    int64_t inv_rtt = (int64_t)1000000 / (int64_t)rtt; /* ~1/RTT scaled */
    int64_t loss_ok = (int64_t)(1000 - (p->loss_permille > 1000 ? 1000 : p->loss_permille));
    s += inv_rtt;                 /* w1 */
    s += loss_ok * 4;             /* w2 */
    s += (int64_t)p->goodput_kbps / 8; /* w3 */
    if (p->cost_metered && !in->allow_metered) s -= 2000;
    if (p->backoff_until_ms > in->now_ms) s -= 5000;
    return s;
}

static int has_healthy(const vlink_policy_input *in, int self) {
    int i;
    for (i = 0; i < in->npaths && i < VLINK_MAX_PATHS; i++) {
        const vlink_path *p = &in->paths[i];
        if (i == self || !p->used) continue;
        if (p->state != VLINK_PATH_VALIDATED) continue;
        if (p->backoff_until_ms > in->now_ms) continue;
        if (!passes_mode(p, in->mode)) continue;
        return 1;
    }
    return 0;
}

typedef struct cand {
    int idx;
    int rank;
    int64_t score;
    uint64_t last_success;
    int prefer;
} cand;

static cand candidate(const vlink_policy_input *in, int i) {
    const vlink_path *p = &in->paths[i];
    return (cand){i, kind_rank(p->kind), score_q16(in, p), p->last_success_ms, preferred(in, i)};
}

static int cmp_cand(const cand *x, const cand *y) {
    if (x->prefer != y->prefer) return y->prefer - x->prefer;
    if (x->rank != y->rank) return x->rank - y->rank;
    if (x->last_success != y->last_success) return x->last_success > y->last_success ? -1 : 1;
    if (x->score != y->score) return x->score > y->score ? -1 : 1;
    return x->idx - y->idx;
}

static int valid_input(const vlink_policy_input *in) {
    if (!in || (unsigned)in->npaths > VLINK_MAX_PATHS || (unsigned)in->mode > VLINK_MODE_DIRECT_ONLY) return 0;
    for (int i = 0; i < in->npaths; i++) {
        if (in->paths[i].used && (unsigned)in->paths[i].kind >= VLINK_PATH_KIND_COUNT) return 0;
    }
    return 1;
}

struct vlink_path_race {
    vlink_policy_input in;
    uint64_t end, next_start, deadline[VLINK_MAX_PATHS];
    unsigned pending, active;
    int winner, done;
};

vlink_path_race *vlink_path_race_open(const vlink_policy_input *in, uint32_t timeout_ms) {
    if (!valid_input(in) || !timeout_ms || in->now_ms > UINT64_MAX - timeout_ms) return NULL;
    vlink_path_race *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->in = *in;
    r->end = in->now_ms + timeout_ms;
    r->next_start = in->now_ms;
    r->winner = -1;
    for (int i = 0; i < in->npaths; i++) {
        const vlink_path *p = &in->paths[i];
        if (p->used && passes_mode(p, in->mode) && p->backoff_until_ms < r->end) r->pending |= 1u << i;
    }
    return r;
}

void vlink_path_race_close(vlink_path_race *r) { free(r); }

static int race_precedes(const vlink_policy_input *in, int i, int j) {
    if (j < 0 || i == in->pin) return 1;
    if (j == in->pin) return 0;
    if (!in->allow_metered && !!in->paths[i].cost_metered != !!in->paths[j].cost_metered)
        return !in->paths[i].cost_metered;
    cand a = candidate(in, i), b = candidate(in, j);
    return cmp_cand(&a, &b) < 0;
}

int vlink_path_race_step(vlink_path_race *r, uint64_t now, int completed, int validated,
                         vlink_path_action *out) {
    if (!r || !out || now < r->in.now_ms || completed < -1 || completed >= r->in.npaths ||
        (completed < 0 && validated) || (completed >= 0 && !r->deadline[completed])) return -1;
    *out = (vlink_path_action){.start = -1, .winner = r->winner};
    if (r->done) return 1;
    r->in.now_ms = now;
    if (completed >= 0 && (r->active & (1u << completed))) {
        r->active &= ~(1u << completed);
        if (validated && now < r->deadline[completed]) r->winner = completed;
    }
    int running = 0;
    uint64_t wake = r->end;
    for (int i = 0; i < r->in.npaths; i++) {
        unsigned bit = 1u << i;
        if (!(r->active & bit)) continue;
        if (r->winner >= 0 || now >= r->deadline[i]) {
            out->cancel_mask |= bit;
            r->active &= ~bit;
        } else {
            running++;
            if (r->deadline[i] < wake) wake = r->deadline[i];
        }
    }
    if (r->winner >= 0 || now >= r->end || !(r->active | r->pending)) {
        out->winner = r->winner;
        r->done = 1;
        return 1;
    }
    int best = -1;
    if (running < 4) {
        for (int i = 0; i < r->in.npaths; i++) {
            if (!(r->pending & (1u << i))) continue;
            uint64_t ready = r->in.paths[i].backoff_until_ms;
            if (ready < r->next_start) ready = r->next_start;
            if (ready <= now && race_precedes(&r->in, i, best)) best = i;
        }
    }
    if (best >= 0) {
        uint32_t budget = vlink_path_budget_ms(r->in.paths[best].kind, 0);
        r->pending &= ~(1u << best);
        r->active |= 1u << best;
        out->start = best;
        out->deadline_ms = r->deadline[best] = r->end - now < budget ? r->end : now + budget;
        r->next_start = r->end - now < 250 ? r->end : now + 250;
        if (out->deadline_ms < wake) wake = out->deadline_ms;
        running++;
    }
    if (running < 4) {
        for (int i = 0; i < r->in.npaths; i++) {
            if (!(r->pending & (1u << i))) continue;
            uint64_t ready = r->in.paths[i].backoff_until_ms;
            if (ready < r->next_start) ready = r->next_start;
            if (ready < wake) wake = ready;
        }
    }
    out->wake_ms = wake;
    return 0;
}

int vlink_policy_plan(const vlink_policy_input *in, vlink_plan *out) {
    cand list[VLINK_MAX_PATHS];
    int n = 0;
    int i;
    int primary = -1, backup = -1, bulk = -1;

    if (!valid_input(in) || !out) return -1;
    memset(out, 0, sizeof *out);
    out->lane_path[0] = out->lane_path[1] = out->lane_path[2] = out->lane_path[3] = -1;
    out->mode = VLINK_PLAN_FAILOVER;

    for (i = 0; i < in->npaths && i < VLINK_MAX_PATHS; i++) {
        const vlink_path *p = &in->paths[i];
        if (!p->used) continue;
        if (!passes_mode(p, in->mode)) continue;
        if (p->state == VLINK_PATH_DEGRADED) continue;
        if (p->state != VLINK_PATH_VALIDATED) continue; /* never route on an unproven path */
        if (p->backoff_until_ms > in->now_ms && has_healthy(in, i)) continue;
        list[n++] = candidate(in, i);
    }
    if (n == 0) {
        snprintf(out->reason, sizeof out->reason, "no usable path");
        return -1;
    }

    /* Pin: if the pinned path is usable, it is the only candidate. */
    if (in->pin >= 0 && in->pin < in->npaths) {
        for (i = 0; i < n; i++) {
            if (list[i].idx == in->pin) {
                out->lane_path[0] = out->lane_path[1] = out->lane_path[2] = out->lane_path[3] =
                    in->pin;
                snprintf(out->reason, sizeof out->reason, "pinned to %s",
                         vlink_path_kind_name(in->paths[in->pin].kind));
                return 0;
            }
        }
    }

    /* Insertion sort: stable, and n is tiny. */
    {
        int j;
        for (i = 1; i < n; i++) {
            cand key = list[i];
            j = i - 1;
            while (j >= 0 && cmp_cand(&key, &list[j]) < 0) {
                list[j + 1] = list[j];
                j--;
            }
            list[j + 1] = key;
        }
    }

    primary = list[0].idx;
    if (!in->allow_metered && in->paths[primary].cost_metered) {
        int k;
        for (k = 1; k < n; k++) {
            if (!in->paths[list[k].idx].cost_metered) {
                primary = list[k].idx;
                break;
            }
        }
    }

    /* Hysteresis: a new path must be clearly better to take over. */
    if (in->current_primary >= 0 && in->current_primary != primary &&
        in->current_primary < in->npaths) {
        const vlink_path *cur = &in->paths[in->current_primary];
        const vlink_path *cand_p = &in->paths[primary];
        int still_ok = 0;
        int k;
        for (k = 0; k < n; k++) {
            if (list[k].idx == in->current_primary) still_ok = 1;
        }
        if (!still_ok) goto done_hysteresis;
        if (cur->used && cur->state == VLINK_PATH_VALIDATED &&
            cur->backoff_until_ms <= in->now_ms) {
            int64_t rtt_gain = (int64_t)cur->srtt_ms - cand_p->srtt_ms;
            int64_t pct = cur->srtt_ms ? rtt_gain * 100 / cur->srtt_ms : 100;
            if (rtt_gain < 25 && pct < 15) {
                primary = in->current_primary;
            }
        }
    }
done_hysteresis:

    /* Cost and hysteresis can change the winner after sorting. Never use the
     * same path as its own backup, or aggregate an unapproved metered link. */
    for (i = 0; i < n; i++) {
        int idx = list[i].idx;
        if (idx == primary) continue;
        const vlink_path *p = &in->paths[idx];
        if (backup < 0 && (!p->cost_metered || in->allow_metered || in->migrating)) backup = idx;
        if (bulk < 0 && (!p->cost_metered || in->allow_metered) &&
            p->independence != in->paths[primary].independence && p->srtt_ms &&
            p->srtt_ms < 150 && p->loss_permille < 20) bulk = idx;
    }

    out->lane_path[0] = out->lane_path[1] = out->lane_path[2] = out->lane_path[3] = primary;
    snprintf(out->reason, sizeof out->reason, "%s(%d) primary, %d candidate(s)",
             vlink_path_kind_name(in->paths[primary].kind), primary, n);

    /* Lane C redundancy: migration window, heavy loss, or jitter. */
    {
        const vlink_path *p = &in->paths[primary];
        if (in->migrating || p->loss_permille > 50 || (in->low_latency && p->rttvar_ms > 30)) {
            if (backup >= 0) {
                out->mode = VLINK_PLAN_REDUNDANT;
                out->redundant_lane_c = 1;
                snprintf(out->reason, sizeof out->reason, "%s primary; C redundant over %s",
                         vlink_path_kind_name(p->kind), vlink_path_kind_name(in->paths[backup].kind));
            }
        }
    }

    /* Lane B aggregation: independence, quality, measured gain, consent. */
    if (in->allow_aggregate && bulk >= 0) {
        const vlink_path *a = &in->paths[primary];
        const vlink_path *b = &in->paths[bulk];
        int quality = a->srtt_ms && a->srtt_ms < 150 && a->loss_permille < 20;
        int gain = in->aggregate_gain_x100 >= 120;
        if ((!a->cost_metered || in->allow_metered) && quality && gain) {
            out->mode = VLINK_PLAN_AGGREGATE;
            out->aggregate_lane_b = 1;
            out->lane_path[3] = bulk;
            snprintf(out->reason, sizeof out->reason,
                     "%s|%s aggregate (gain %d%%, independent)",
                     vlink_path_kind_name(a->kind), vlink_path_kind_name(b->kind),
                     in->aggregate_gain_x100);
        }
    }

    return 0;
}

void vlink_direct_upgrade_init(vlink_direct_upgrade *u, int relay_path_id, uint64_t window_ms) {
    if (!u) return;
    memset(u, 0, sizeof *u);
    u->state = VLINK_UPGRADE_IDLE;
    u->window_ms = window_ms ? window_ms : 60000u;
    u->direct_path_id = -1;
    u->relay_path_id = relay_path_id;
    u->relay_alive = (relay_path_id >= 0) ? 1 : 0;
}

int vlink_direct_upgrade_start(vlink_direct_upgrade *u, uint64_t now_ms) {
    if (!u) return -1;
    if (u->state == VLINK_UPGRADE_DIRECT) return -1;
    if (u->state == VLINK_UPGRADE_STAY_RELAY && now_ms < u->cooldown_until_ms) return -1;
    u->state = VLINK_UPGRADE_PROBING;
    u->started_ms = now_ms;
    return 0;
}

int vlink_direct_upgrade_step(vlink_direct_upgrade *u, uint64_t now_ms) {
    if (!u) return VLINK_UPGRADE_IDLE;
    if (u->state == VLINK_UPGRADE_PROBING && now_ms >= u->started_ms &&
        (now_ms - u->started_ms) >= u->window_ms) {
        u->state = VLINK_UPGRADE_STAY_RELAY;
        u->cooldown_until_ms = (now_ms <= UINT64_MAX - 30000u) ? (now_ms + 30000u) : UINT64_MAX;
    }
    return u->state;
}

int vlink_direct_upgrade_on_direct_ready(vlink_direct_upgrade *u, int direct_path_id) {
    if (!u || direct_path_id < 0) return -1;
    u->direct_path_id = direct_path_id;
    u->state = VLINK_UPGRADE_DIRECT;
    return 0;
}

int vlink_direct_upgrade_on_relay_lost(vlink_direct_upgrade *u) {
    if (!u) return 0;
    u->relay_alive = 0;
    return (u->state == VLINK_UPGRADE_DIRECT && u->direct_path_id >= 0) ? 1 : 0;
}

uint64_t vlink_relay_ramp_bps(uint64_t elapsed_ms, int is_direct) {
    if (is_direct) return 0;
    if (elapsed_ms < 1500u) return 1200000u;
    if (elapsed_ms < 3500u) return 2600000u;
    return 4900000u;
}

size_t vlink_path_diagnose(int path_kind, uint32_t srtt_ms, uint32_t loss_permille,
                           int fake_ip_seen, int symmetric_nat, int upgrade_state,
                           char *out, size_t out_cap) {
    if (!out || out_cap == 0) return 0;
    const char *kind = vlink_path_kind_name(path_kind);
    const char *hint = "";
    if (fake_ip_seen) {
        hint = " | warning: Fake-IP (198.18.0.0/15) detected; bypass proxy DNS for STUN/relay domain";
    } else if (symmetric_nat && path_kind == VLINK_PATH_RELAY) {
        hint = " | note: symmetric NAT detected; staying on relay";
    } else if (upgrade_state == VLINK_UPGRADE_PROBING) {
        hint = " | note: background P2P upgrade in progress";
    } else if (upgrade_state == VLINK_UPGRADE_DIRECT) {
        hint = " | note: upgraded to direct P2P";
    }
    if (loss_permille > 1000u) loss_permille = 1000u;
    int n = snprintf(out, out_cap, "path=%s rtt=%ums loss=%.1f%%%s",
                     kind, (unsigned)srtt_ms, (double)loss_permille / 10.0, hint);
    if (n < 0) {
        out[0] = '\0';
        return 0;
    }
    return (size_t)n >= out_cap ? out_cap - 1 : (size_t)n;
}
