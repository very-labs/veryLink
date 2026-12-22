#include "vlink_path_race.h"
#include <string.h>

static uint32_t compute_score(const vlink_path_cand *c) {
    if (!c || !c->used || !c->probed || !c->reachable) return 0;
    uint32_t base = 400u;
    switch (c->tier) {
    case VLINK_TIER_LAN:           base = 1000u; break;
    case VLINK_TIER_DIRECT:        base = 820u;  break;
    case VLINK_TIER_PRIMARY_RELAY: base = 650u;  break;
    case VLINK_TIER_BULK_RELAY:    base = 580u;  break;
    }
    uint32_t rtt_pen = c->ema_rtt_ms > 500u ? 500u : c->ema_rtt_ms;
    uint32_t loss_pen = (uint32_t)c->loss_permille * 2u;
    uint32_t pen = rtt_pen + loss_pen;
    return base > pen ? (base - pen) : 1u;
}

static int cand_is_fresh(const vlink_path_race *r, const vlink_path_cand *c, uint64_t now_ms) {
    if (!c || !c->used || !c->probed || !c->reachable) return 0;
    return now_ms >= c->last_ok_ms && (now_ms - c->last_ok_ms) <= r->probe_stale_ms;
}

static int cand_beats_primary(const vlink_path_cand *c, const vlink_path_cand *cur) {
    if (!cur || !cur->reachable) return 1;
    int tier_upgrade = (c->tier < cur->tier && c->loss_permille <= 20u);
    uint64_t c_rtt = (uint64_t)c->ema_rtt_ms;
    uint64_t cur_rtt = (uint64_t)cur->ema_rtt_ms;
    int rtt_better = (cur_rtt > 0 && c_rtt + 15u <= cur_rtt && c_rtt * 4u <= cur_rtt * 3u);
    int score_better = (c->score >= cur->score + 20u);
    return score_better && (tier_upgrade || rtt_better);
}

static vlink_path_cand *find_cand(vlink_path_race *r, uint32_t id) {
    if (!r || !id) return NULL;
    for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) {
        if (r->cands[i].used && r->cands[i].id == id) return &r->cands[i];
    }
    return NULL;
}

static const vlink_path_cand *find_cand_const(const vlink_path_race *r, uint32_t id) {
    if (!r || !id) return NULL;
    for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) {
        if (r->cands[i].used && r->cands[i].id == id) return &r->cands[i];
    }
    return NULL;
}

void vlink_path_race_init(vlink_path_race *r) {
    if (!r) return;
    memset(r, 0, sizeof *r);
    r->cooldown_ms = 15000u;
    r->bulk_idle_ms = 60000u;
    r->probe_stale_ms = 30000u;
}

int vlink_path_race_add(vlink_path_race *r, uint32_t id, vlink_path_tier tier) {
    if (!r || !id) return -1;
    if ((int)tier < (int)VLINK_TIER_LAN || (int)tier > (int)VLINK_TIER_BULK_RELAY) return -1;
    if (find_cand(r, id)) return -1;
    for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) {
        if (!r->cands[i].used) {
            memset(&r->cands[i], 0, sizeof r->cands[i]);
            r->cands[i].used = 1;
            r->cands[i].id = id;
            r->cands[i].tier = tier;
            /* Unprobed paths start with score 0 so they never beat a live probed path. */
            return 0;
        }
    }
    return -1;
}

int vlink_path_race_remove(vlink_path_race *r, uint32_t id) {
    vlink_path_cand *c = find_cand(r, id);
    if (!c) return -1;
    if (r->active_primary_id == id) r->active_primary_id = 0;
    if (r->active_bulk_id == id) {
        r->active_bulk_id = 0;
        r->bulk_idle_active = 0;
        r->bulk_idle_since_ms = 0;
    }
    if (r->last_good_id == id) r->last_good_id = 0;
    memset(c, 0, sizeof *c);
    return 0;
}

static void push_unique(uint32_t *out, size_t *n, size_t cap, uint32_t id) {
    if (!id || *n >= cap) return;
    for (size_t i = 0; i < *n; ++i) if (out[i] == id) return;
    out[(*n)++] = id;
}

size_t vlink_path_race_first_wave(const vlink_path_race *r, int on_wifi,
                                  uint32_t *out_ids, size_t max_out) {
    if (!r || !out_ids || max_out == 0) return 0;
    size_t n = 0;
    if (on_wifi) {
        for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i)
            if (r->cands[i].used && r->cands[i].tier == VLINK_TIER_LAN)
                push_unique(out_ids, &n, max_out, r->cands[i].id);
    }
    if (r->last_good_id) {
        const vlink_path_cand *lg = find_cand_const(r, r->last_good_id);
        if (lg && (on_wifi || lg->tier != VLINK_TIER_LAN))
            push_unique(out_ids, &n, max_out, lg->id);
    }
    vlink_path_tier order[3] = { VLINK_TIER_PRIMARY_RELAY, VLINK_TIER_DIRECT, VLINK_TIER_BULK_RELAY };
    for (int t = 0; t < 3; ++t) {
        for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i)
            if (r->cands[i].used && r->cands[i].tier == order[t])
                push_unique(out_ids, &n, max_out, r->cands[i].id);
    }
    return n;
}

void vlink_path_race_set_active(vlink_path_race *r, uint32_t id, uint64_t now_ms) {
    if (!r) return;
    vlink_path_cand *c = find_cand(r, id);
    if (!c) return;
    r->active_primary_id = id;
    r->last_good_id = id;
    r->last_switch_ms = now_ms;
    /* Never allow primary and bulk to point to the same path! */
    if (r->active_bulk_id == id) {
        r->active_bulk_id = 0;
        r->bulk_idle_active = 0;
        r->bulk_idle_since_ms = 0;
    }
    for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) r->cands[i].consecutive_wins = 0;
}

int vlink_path_race_record_probe(vlink_path_race *r, uint32_t id, int ok,
                                 uint32_t rtt_ms, uint16_t loss_permille, uint64_t now_ms) {
    vlink_path_cand *c = find_cand(r, id);
    if (!c) return -1;
    c->probed = 1;
    c->last_probe_ms = now_ms;
    c->reachable = ok ? 1 : 0;
    if (!ok) {
        c->loss_permille = 1000u;
        c->score = 0;
        c->consecutive_wins = 0;
        return 0;
    }
    c->last_ok_ms = now_ms;
    c->loss_permille = loss_permille > 1000u ? 1000u : loss_permille;
    uint32_t clamped_rtt = rtt_ms > 60000u ? 60000u : rtt_ms;
    if (c->ema_rtt_ms == 0) c->ema_rtt_ms = clamped_rtt;
    else c->ema_rtt_ms = (uint32_t)(((uint64_t)c->ema_rtt_ms * 3u + (uint64_t)clamped_rtt) / 4u);
    c->score = compute_score(c);

    if (c->id == r->active_primary_id) {
        /* Primary updated: clear stale win counters on candidates that no longer beat primary */
        for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) {
            vlink_path_cand *other = &r->cands[i];
            if (!other->used || other->id == c->id) continue;
            if (!cand_beats_primary(other, c)) other->consecutive_wins = 0;
        }
        return 0;
    }

    const vlink_path_cand *cur = find_cand_const(r, r->active_primary_id);
    if (cur && cand_beats_primary(c, cur)) {
        if (c->consecutive_wins < 255u) c->consecutive_wins++;
    } else {
        c->consecutive_wins = 0;
    }
    return 0;
}

vlink_promote_action vlink_path_race_evaluate(vlink_path_race *r, uint64_t now_ms,
                                              unsigned bulk_active_streams,
                                              uint32_t *out_target_id) {
    if (!r || !out_target_id) return VLINK_PROMOTE_NONE;
    *out_target_id = 0;

    uint32_t primary_id = r->active_primary_id;
    const vlink_path_cand *cur = NULL;
    if (primary_id != 0) {
        for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) {
            if (r->cands[i].id == primary_id && r->cands[i].used) {
                cur = &r->cands[i];
                break;
            }
        }
    }
    int cur_down = (!cur || !cand_is_fresh(r, cur, now_ms));

    /* 1. Failover immediately if primary is down/stale; otherwise obey cooldown & live 2-win hysteresis */
    int cooldown_ok = (now_ms >= r->last_switch_ms && (now_ms - r->last_switch_ms) >= r->cooldown_ms);
    if (!cur_down && !cooldown_ok && r->active_bulk_id == 0 && bulk_active_streams < 2u) {
        return VLINK_PROMOTE_NONE;
    }
    if (cur_down || cooldown_ok) {
        const vlink_path_cand *best = NULL;
        for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) {
            const vlink_path_cand *c = &r->cands[i];
            if (!cand_is_fresh(r, c, now_ms) || c->id == r->active_primary_id) continue;
            if (!cur_down && (c->consecutive_wins < 2u || !cand_beats_primary(c, cur))) continue;
            if (!best || c->score > best->score) best = c;
        }
        if (best) {
            *out_target_id = best->id;
            r->active_primary_id = best->id;
            r->last_good_id = best->id;
            r->last_switch_ms = now_ms;
            if (r->active_bulk_id == best->id) {
                r->active_bulk_id = 0;
                r->bulk_idle_active = 0;
                r->bulk_idle_since_ms = 0;
            }
            for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) r->cands[i].consecutive_wins = 0;
            return VLINK_PROMOTE_SWITCH_PRIMARY;
        }
    }

    /* 2. Check health of existing active_bulk_id: immediately deactivate if stale/unhealthy */
    if (r->active_bulk_id) {
        const vlink_path_cand *bc = find_cand_const(r, r->active_bulk_id);
        if (!bc || !cand_is_fresh(r, bc, now_ms) || bc->loss_permille > 30u || bc->id == r->active_primary_id) {
            *out_target_id = r->active_bulk_id;
            r->active_bulk_id = 0;
            r->bulk_idle_active = 0;
            r->bulk_idle_since_ms = 0;
            return VLINK_PROMOTE_DEACTIVATE_BULK;
        }
    }

    /* 3. Demand-driven secondary bulk path activation / 60s idle sleep (battery-friendly) */
    if (bulk_active_streams >= 2u) {
        r->bulk_idle_active = 0;
        r->bulk_idle_since_ms = 0;
        if (!r->active_bulk_id) {
            const vlink_path_cand *best_bulk = NULL;
            for (unsigned i = 0; i < VLINK_RACE_MAX_PATHS; ++i) {
                const vlink_path_cand *c = &r->cands[i];
                if (!cand_is_fresh(r, c, now_ms) || c->id == r->active_primary_id) continue;
                if (c->loss_permille > 30u) continue;
                if (c->tier != VLINK_TIER_DIRECT && c->tier != VLINK_TIER_BULK_RELAY) continue;
                if (!best_bulk || c->score > best_bulk->score) best_bulk = c;
            }
            if (best_bulk) {
                r->active_bulk_id = best_bulk->id;
                *out_target_id = best_bulk->id;
                return VLINK_PROMOTE_ACTIVATE_BULK;
            }
        }
    } else if (r->active_bulk_id) {
        if (!r->bulk_idle_active) {
            r->bulk_idle_active = 1;
            r->bulk_idle_since_ms = now_ms;
        } else if (now_ms >= r->bulk_idle_since_ms &&
                   (now_ms - r->bulk_idle_since_ms) >= r->bulk_idle_ms) {
            *out_target_id = r->active_bulk_id;
            r->active_bulk_id = 0;
            r->bulk_idle_active = 0;
            r->bulk_idle_since_ms = 0;
            return VLINK_PROMOTE_DEACTIVATE_BULK;
        }
    }
    return VLINK_PROMOTE_NONE;
}
