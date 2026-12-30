#include "vlink_multipath.h"
#include <string.h>

static const uint64_t k_default_bw_bps = 1048576ULL; /* 1 MiB/s conservative initial estimate */
static const uint64_t k_max_bw_bps     = 10ULL * 1000ULL * 1000ULL * 1000ULL; /* 10 GB/s cap */

void vlink_mp_init(vlink_mp_scheduler *mp, vlink_mp_mode mode) {
    if (!mp) return;
    memset(mp, 0, sizeof *mp);
    mp->mode = (mode == VLINK_MP_MAIN_BACKUP || mode == VLINK_MP_REDUNDANT || mode == VLINK_MP_ECF_STREAM)
        ? mode : VLINK_MP_MAIN_BACKUP;
    mp->primary_idx = -1;
    mp->promote_cand_idx = -1;
    mp->max_loss_permille = 150u;
    mp->failover_rtt_ms = 400u;
    mp->promote_threshold = 2u;
}

void vlink_mp_set_mode(vlink_mp_scheduler *mp, vlink_mp_mode mode) {
    if (!mp) return;
    if (mode != VLINK_MP_MAIN_BACKUP && mode != VLINK_MP_REDUNDANT && mode != VLINK_MP_ECF_STREAM)
        return;
    mp->mode = mode;
    mp->promote_cand_idx = -1;
    mp->promote_wins = 0;
    mp->promote_watch_cur = 0;
}

void vlink_mp_configure(vlink_mp_scheduler *mp,
                        uint32_t max_loss_permille,
                        uint32_t failover_rtt_ms,
                        uint8_t promote_threshold) {
    if (!mp) return;
    if (max_loss_permille > 0u) {
        mp->max_loss_permille = (max_loss_permille > 1000u) ? 1000u : max_loss_permille;
    }
    if (failover_rtt_ms > 0u) {
        mp->failover_rtt_ms = (failover_rtt_ms < 10u) ? 10u : failover_rtt_ms;
    }
    if (promote_threshold > 0u) {
        mp->promote_threshold = (promote_threshold > 16u) ? 16u : promote_threshold;
    }
}

static int find_path_idx(const vlink_mp_scheduler *mp, uint32_t path_id) {
    for (size_t i = 0; i < VLINK_MP_MAX_PATHS; ++i) {
        if (mp->paths[i].active && mp->paths[i].path_id == path_id) return (int)i;
    }
    return -1;
}

static int path_usable(const vlink_mp_scheduler *mp, const vlink_mp_path *p) {
    return p->active && p->healthy && p->loss_permille <= mp->max_loss_permille;
}

int vlink_mp_update_path(vlink_mp_scheduler *mp, uint32_t path_id, uint8_t tier,
                         int healthy, uint32_t srtt_ms, uint32_t loss_permille, uint64_t bw_bps) {
    if (!mp || path_id == 0) return -1;
    int idx = find_path_idx(mp, path_id);
    if (idx < 0) {
        for (size_t i = 0; i < VLINK_MP_MAX_PATHS; ++i) {
            if (!mp->paths[i].active) { idx = (int)i; break; }
        }
        if (idx < 0) return -1;
        memset(&mp->paths[idx], 0, sizeof mp->paths[idx]);
        mp->paths[idx].active = 1;
        mp->paths[idx].path_id = path_id;
    }
    vlink_mp_path *p = &mp->paths[idx];
    p->tier = tier;
    p->healthy = healthy ? 1 : 0;
    p->srtt_ms = (srtt_ms == 0u) ? 1u : srtt_ms;
    p->loss_permille = (loss_permille > 1000u) ? 1000u : loss_permille;
    if (bw_bps == 0ULL) p->bw_bps = p->bw_bps ? p->bw_bps : k_default_bw_bps;
    else p->bw_bps = (bw_bps > k_max_bw_bps) ? k_max_bw_bps : bw_bps;
    p->update_gen = ++mp->telemetry_gen;
    return 0;
}

void vlink_mp_remove_path(vlink_mp_scheduler *mp, uint32_t path_id) {
    if (!mp) return;
    int idx = find_path_idx(mp, path_id);
    if (idx < 0) return;
    memset(&mp->paths[idx], 0, sizeof mp->paths[idx]);
    if (mp->primary_idx == idx) {
        mp->primary_idx = -1;
        mp->promote_cand_idx = -1;
        mp->promote_wins = 0;
        mp->promote_watch_cur = 0;
    } else if (mp->promote_cand_idx == idx) {
        mp->promote_cand_idx = -1;
        mp->promote_wins = 0;
        mp->promote_watch_cur = 0;
    }
}

/* Overflow-safe ECF estimated completion time in milliseconds, discounting path packet loss:
 * eff_bw = max(1, bw_bps * (1000 - loss_permille) / 1000)
 * finish_ms = srtt_ms + ((inflight_bytes + add_bytes) * 1000) / eff_bw */
static uint64_t ecf_finish_ms(const vlink_mp_path *p, uint64_t add_bytes) {
    uint64_t raw_bw = p->bw_bps ? p->bw_bps : k_default_bw_bps;
    if (raw_bw > k_max_bw_bps) raw_bw = k_max_bw_bps; /* Guard against direct struct mutation */
    uint64_t keep = (p->loss_permille >= 999u) ? 1ULL : (uint64_t)(1000u - p->loss_permille);
    uint64_t bw = (raw_bw / 1000ULL) * keep + ((raw_bw % 1000ULL) * keep) / 1000ULL;
    if (bw == 0ULL) bw = 1ULL;

    uint64_t total = (add_bytes > UINT64_MAX - p->inflight_bytes)
        ? UINT64_MAX
        : (p->inflight_bytes + add_bytes);
    /* Split division to guarantee zero u64 multiplication overflow even for multi-GiB streams */
    uint64_t whole_sec = total / bw;
    uint64_t rem_bytes = total % bw;
    uint64_t tx_ms;
    if (whole_sec > (UINT64_MAX / 1000ULL) - 1ULL) {
        tx_ms = UINT64_MAX - p->srtt_ms;
    } else {
        tx_ms = whole_sec * 1000ULL + (rem_bytes * 1000ULL) / bw;
    }
    return (tx_ms > UINT64_MAX - (uint64_t)p->srtt_ms) ? UINT64_MAX : ((uint64_t)p->srtt_ms + tx_ms);
}

static int is_better_primary(const vlink_mp_scheduler *mp, const vlink_mp_path *a, const vlink_mp_path *b) {
    int a_deg = (a->loss_permille > mp->max_loss_permille) || (a->srtt_ms >= mp->failover_rtt_ms);
    int b_deg = (b->loss_permille > mp->max_loss_permille) || (b->srtt_ms >= mp->failover_rtt_ms);
    if (a_deg != b_deg) return !a_deg; /* Healthy/low-RTT path ALWAYS beats spiked/lossy lower-tier path! */
    if (a_deg && b_deg && a->loss_permille != b->loss_permille)
        return a->loss_permille < b->loss_permille;
    if (a->tier != b->tier) return a->tier < b->tier;
    return a->srtt_ms < b->srtt_ms;
}

int vlink_mp_select(vlink_mp_scheduler *mp, uint64_t est_bytes,
                    uint32_t *out_ids, size_t out_cap) {
    if (!mp || !out_ids || out_cap == 0) return -1;

    int usable[VLINK_MP_MAX_PATHS];
    size_t n_usable = 0;
    for (size_t i = 0; i < VLINK_MP_MAX_PATHS; ++i) {
        if (path_usable(mp, &mp->paths[i])) usable[n_usable++] = (int)i;
    }
    /* Degraded fallback: if all active paths exceed max_loss_permille, still pick any healthy one */
    if (n_usable == 0) {
        for (size_t i = 0; i < VLINK_MP_MAX_PATHS; ++i) {
            if (mp->paths[i].active && mp->paths[i].healthy) usable[n_usable++] = (int)i;
        }
    }
    if (n_usable == 0) return 0;

    if (mp->mode == VLINK_MP_REDUNDANT) {
        /* Sort usable paths fastest-first (insertion sort on <= 4 elements) */
        for (size_t i = 1; i < n_usable; ++i) {
            int key = usable[i];
            size_t j = i;
            while (j > 0 && mp->paths[usable[j - 1]].srtt_ms > mp->paths[key].srtt_ms) {
                usable[j] = usable[j - 1];
                j--;
            }
            usable[j] = key;
        }
        size_t emit = (n_usable < out_cap) ? n_usable : out_cap;
        for (size_t i = 0; i < emit; ++i) out_ids[i] = mp->paths[usable[i]].path_id;
        return (int)emit;
    }

    if (mp->mode == VLINK_MP_MAIN_BACKUP) {
        int best = usable[0];
        int primary_in_usable = 0;
        for (size_t i = 0; i < n_usable; ++i) {
            if (usable[i] == mp->primary_idx) primary_in_usable = 1;
            if (i > 0 && is_better_primary(mp, &mp->paths[usable[i]], &mp->paths[best])) best = usable[i];
        }
        if (mp->primary_idx < 0 || !primary_in_usable) {
            mp->primary_idx = best;
            mp->promote_cand_idx = -1;
            mp->promote_wins = 0;
            mp->promote_watch_cur = 0;
        } else if (best != mp->primary_idx) {
            const vlink_mp_path *cur = &mp->paths[mp->primary_idx];
            const vlink_mp_path *cand = &mp->paths[best];
            int cur_spiked = (cur->srtt_ms >= mp->failover_rtt_ms) || (cur->loss_permille > mp->max_loss_permille);
            int cand_clean = (cand->srtt_ms < mp->failover_rtt_ms) && (cand->loss_permille <= mp->max_loss_permille);
            int clearly_better = (cand_clean && cand->tier < cur->tier) ||
                                 (cur_spiked && cand_clean) ||
                                 (cur_spiked && cand->loss_permille + 50u < cur->loss_permille) ||
                                 (cur->srtt_ms >= mp->failover_rtt_ms && (uint64_t)cand->srtt_ms + 30ULL < (uint64_t)cur->srtt_ms) ||
                                 ((uint64_t)cand->srtt_ms * 10ULL <= (uint64_t)cur->srtt_ms * 8ULL);
            if (clearly_better) {
                /* Watch ONLY the triggering path's update_gen (cur for failover spikes, cand for
                 * promotions); reset if the trigger mode flips (e.g. cur recovered from a spike). */
                uint8_t want_watch_cur = cur_spiked ? 1u : 0u;
                if (mp->promote_cand_idx != best || mp->promote_watch_cur != want_watch_cur) {
                    mp->promote_cand_idx = best;
                    mp->promote_wins = 1;
                    mp->promote_watch_cur = want_watch_cur;
                    mp->last_promote_gen = want_watch_cur ? cur->update_gen : cand->update_gen;
                } else {
                    uint64_t watched_gen = mp->promote_watch_cur ? cur->update_gen : cand->update_gen;
                    if (watched_gen != mp->last_promote_gen) {
                        mp->promote_wins++;
                        mp->last_promote_gen = watched_gen;
                    }
                }
                uint8_t need = mp->promote_threshold ? mp->promote_threshold : 2u;
                if (mp->promote_wins >= need) {
                    mp->primary_idx = best;
                    mp->promote_cand_idx = -1;
                    mp->promote_wins = 0;
                    mp->promote_watch_cur = 0;
                }
            } else {
                mp->promote_cand_idx = -1;
                mp->promote_wins = 0;
                mp->promote_watch_cur = 0;
            }
        } else {
            /* Current primary remains best -> clear any stale single-win promotion counter */
            mp->promote_cand_idx = -1;
            mp->promote_wins = 0;
            mp->promote_watch_cur = 0;
        }
        out_ids[0] = mp->paths[mp->primary_idx].path_id;
        return 1;
    }

    /* VLINK_MP_ECF_STREAM: Earliest-Completion-First with asymmetric slow-path guard */
    int fastest_idx = usable[0];
    for (size_t i = 1; i < n_usable; ++i) {
        if (mp->paths[usable[i]].srtt_ms < mp->paths[fastest_idx].srtt_ms)
            fastest_idx = usable[i];
    }
    uint64_t fastest_fin = ecf_finish_ms(&mp->paths[fastest_idx], est_bytes);
    int chosen = fastest_idx;
    uint64_t chosen_fin = fastest_fin;

    for (size_t i = 0; i < n_usable; ++i) {
        int idx = usable[i];
        if (idx == fastest_idx) continue;
        uint64_t fin = ecf_finish_ms(&mp->paths[idx], est_bytes);
        /* BLEST/ECF guard: only spill onto a higher-RTT path if it finishes STRICTLY faster
         * than waiting for the lower-RTT path to drain its inflight queue! */
        if (fin < chosen_fin) {
            chosen = idx;
            chosen_fin = fin;
        }
    }
    out_ids[0] = mp->paths[chosen].path_id;
    return 1;
}

int vlink_mp_on_stream_open(vlink_mp_scheduler *mp, uint32_t path_id, uint64_t est_bytes) {
    if (!mp) return -1;
    int idx = find_path_idx(mp, path_id);
    if (idx < 0) return -1;
    vlink_mp_path *p = &mp->paths[idx];
    p->active_streams++;
    p->inflight_bytes = (est_bytes > UINT64_MAX - p->inflight_bytes)
        ? UINT64_MAX
        : (p->inflight_bytes + est_bytes);
    return 0;
}

int vlink_mp_on_stream_close(vlink_mp_scheduler *mp, uint32_t path_id, uint64_t est_bytes) {
    if (!mp) return -1;
    int idx = find_path_idx(mp, path_id);
    if (idx < 0) return -1;
    vlink_mp_path *p = &mp->paths[idx];
    if (p->active_streams > 0) p->active_streams--;
    p->inflight_bytes = (est_bytes >= p->inflight_bytes) ? 0ULL : (p->inflight_bytes - est_bytes);
    return 0;
}

/* ---- 256-Packet Sliding Deduplicator (wrapping 32-bit sequence, strict RFC 1982) ---- */

static int seq32_more_recent(uint32_t a, uint32_t b) {
    return ((a > b) && ((uint32_t)(a - b) < 0x80000000u)) ||
           ((a < b) && ((uint32_t)(b - a) > 0x80000000u));
}

static void dedup_shift_left(uint64_t w[4], uint32_t shift) {
    if (shift == 0u) return;
    if (shift >= VLINK_MP_DEDUP_WINDOW) {
        w[0] = w[1] = w[2] = w[3] = 0ULL;
        return;
    }
    uint32_t words = shift / 64u;
    uint32_t bits  = shift % 64u;
    uint64_t tmp[4] = {0, 0, 0, 0};
    for (uint32_t i = 0; i < 4u; ++i) {
        if (i + words < 4u) tmp[i + words] |= w[i] << bits;
        if (bits != 0u && i + words + 1u < 4u) tmp[i + words + 1u] |= w[i] >> (64u - bits);
    }
    memcpy(w, tmp, sizeof tmp);
}

static void dedup_set_bit(uint64_t w[4], uint32_t pos) {
    w[pos / 64u] |= (1ULL << (pos % 64u));
}

static int dedup_test_bit(const uint64_t w[4], uint32_t pos) {
    return (w[pos / 64u] & (1ULL << (pos % 64u))) != 0ULL;
}

void vlink_mp_dedup_init(vlink_mp_dedup *d) {
    if (!d) return;
    memset(d, 0, sizeof *d);
}

int vlink_mp_dedup_accept(vlink_mp_dedup *d, uint32_t seq) {
    if (!d) return -1;
    if (!d->initialized) {
        d->initialized = 1;
        d->highest_seq = seq;
        memset(d->window_bits, 0, sizeof d->window_bits);
        d->delivered++;
        return 1;
    }
    if (seq == d->highest_seq) {
        d->duplicates++;
        return 0;
    }
    if (seq32_more_recent(seq, d->highest_seq)) {
        uint32_t diff = (uint32_t)(seq - d->highest_seq);
        if (diff <= VLINK_MP_DEDUP_WINDOW) {
            dedup_shift_left(d->window_bits, diff);
            dedup_set_bit(d->window_bits, diff - 1u);
        } else {
            memset(d->window_bits, 0, sizeof d->window_bits);
        }
        d->highest_seq = seq;
        d->delivered++;
        return 1;
    }
    uint32_t diff = (uint32_t)(d->highest_seq - seq);
    if (diff == 0u || diff > VLINK_MP_DEDUP_WINDOW) {
        d->stale_dropped++;
        return 0;
    }
    if (dedup_test_bit(d->window_bits, diff - 1u)) {
        d->duplicates++;
        return 0;
    }
    dedup_set_bit(d->window_bits, diff - 1u);
    d->delivered++;
    return 1;
}
