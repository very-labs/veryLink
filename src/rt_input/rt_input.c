#include "vlink_rt_input.h"
#include <string.h>

void vlink_rt_audio_init(vlink_rt_audio_queue *q, uint64_t max_age_us, uint64_t target_age_us) {
    if (!q) return;
    memset(q, 0, sizeof *q);
    q->max_age_us = max_age_us ? max_age_us : 1000000ULL;
    q->target_age_us = target_age_us && target_age_us < q->max_age_us
                     ? target_age_us : (q->max_age_us / 2ULL);
}

int vlink_rt_audio_push(vlink_rt_audio_queue *q, uint64_t capture_us,
                        const int16_t *pcm, uint16_t samples) {
    if (!q || !pcm || samples == 0 || samples > VLINK_RT_AUDIO_MAX_SAMPLES) return -1;

    /* Drop oldest frames when ring is full or queued span exceeds max_age_us -> trim to target_age_us.
     * Note: dropped frames ALREADY consumed their monotonic `seq`, so receiver detects exact gap! */
    if (q->count > 0) {
        const vlink_rt_audio_frame *oldest = &q->ring[q->head];
        if (capture_us >= oldest->capture_us && (capture_us - oldest->capture_us) > q->max_age_us) {
            while (q->count > 0) {
                const vlink_rt_audio_frame *o = &q->ring[q->head];
                if (o->capture_us >= capture_us || (capture_us - o->capture_us) <= q->target_age_us) break;
                q->head = (q->head + 1u) % VLINK_RT_AUDIO_QUEUE_CAP;
                q->count--;
                q->dropped_frames++;
            }
        }
    }
    if (q->count == VLINK_RT_AUDIO_QUEUE_CAP) {
        q->head = (q->head + 1u) % VLINK_RT_AUDIO_QUEUE_CAP;
        q->count--;
        q->dropped_frames++;
    }

    uint32_t tail = (q->head + q->count) & (VLINK_RT_AUDIO_QUEUE_CAP - 1u);
    vlink_rt_audio_frame *dst = &q->ring[tail];
    dst->capture_us = capture_us;
    dst->seq = q->next_seq++;
    dst->samples = samples;
    memcpy(dst->pcm, pcm, (size_t)samples * sizeof(int16_t));
    if (samples < VLINK_RT_AUDIO_MAX_SAMPLES) {
        memset(dst->pcm + samples, 0, (size_t)(VLINK_RT_AUDIO_MAX_SAMPLES - samples) * sizeof(int16_t));
    }
    q->count++;
    return 0;
}

int vlink_rt_audio_pop(vlink_rt_audio_queue *q, vlink_rt_audio_frame *out) {
    if (!q || !out || q->count == 0) return 0;
    const vlink_rt_audio_frame *src = &q->ring[q->head];
    out->capture_us = src->capture_us;
    out->seq = src->seq;
    out->samples = src->samples;
    if (src->samples > 0 && src->samples <= VLINK_RT_AUDIO_MAX_SAMPLES) {
        memcpy(out->pcm, src->pcm, (size_t)src->samples * sizeof(int16_t));
    }
    q->head = (q->head + 1u) & (VLINK_RT_AUDIO_QUEUE_CAP - 1u);
    q->count--;
    return 1;
}

void vlink_rt_pointer_init(vlink_rt_pointer *p) {
    if (!p) return;
    memset(p, 0, sizeof *p);
}

void vlink_rt_pointer_add(vlink_rt_pointer *p, int32_t dx, int32_t dy, uint64_t now_ms) {
    if (!p) return;
    p->x_total += (int64_t)dx;
    p->y_total += (int64_t)dy;
    p->last_move_ms = now_ms;
    p->tail_stage = 1u; /* Schedule +8ms then +24ms trailing stop-realign packets */
}

int vlink_rt_pointer_poll_tail(vlink_rt_pointer *p, uint64_t now_ms,
                               int64_t *out_x, int64_t *out_y) {
    if (!p || p->tail_stage == 0 || now_ms < p->last_move_ms) return 0;
    uint64_t elapsed = now_ms - p->last_move_ms;
    if (p->tail_stage == 1u && elapsed >= 8ULL) {
        p->tail_stage = (elapsed >= 24ULL) ? 0u : 2u;
        if (out_x) *out_x = p->x_total;
        if (out_y) *out_y = p->y_total;
        return 1;
    }
    if (p->tail_stage == 2u && elapsed >= 24ULL) {
        p->tail_stage = 0u;
        if (out_x) *out_x = p->x_total;
        if (out_y) *out_y = p->y_total;
        return 1;
    }
    return 0;
}

void vlink_input_guard_init(vlink_input_guard *g) {
    if (!g) return;
    memset(g, 0, sizeof *g);
}

void vlink_input_guard_key(vlink_input_guard *g, uint8_t keycode, int down) {
    if (!g) return;
    unsigned w = keycode >> 6;
    uint64_t bit = 1ULL << (keycode & 63u);
    if (down) g->keys_bitmap[w] |= bit;
    else      g->keys_bitmap[w] &= ~bit;
}

void vlink_input_guard_mod(vlink_input_guard *g, uint8_t mod_mask, int down) {
    if (!g) return;
    if (down) g->modifiers |= mod_mask;
    else      g->modifiers &= (uint8_t)(~mod_mask);
}

void vlink_input_guard_button(vlink_input_guard *g, uint8_t btn_mask, int down) {
    if (!g) return;
    if (down) g->mouse_buttons |= btn_mask;
    else      g->mouse_buttons &= (uint8_t)(~btn_mask);
}

int vlink_input_guard_any_held(const vlink_input_guard *g) {
    if (!g) return 0;
    uint64_t acc = g->keys_bitmap[0] | g->keys_bitmap[1] | g->keys_bitmap[2] | g->keys_bitmap[3];
    return acc != 0 || g->modifiers != 0 || g->mouse_buttons != 0;
}

unsigned vlink_input_guard_release_all(vlink_input_guard *g, void *ctx,
                                       vlink_release_key_fn on_key,
                                       vlink_release_mod_fn on_mod,
                                       vlink_release_btn_fn on_btn) {
    if (!g) return 0;
    /* Snapshot & clear ALL held state BEFORE firing any callback (re-entrancy safe). */
    uint64_t keys[4];
    memcpy(keys, g->keys_bitmap, sizeof keys);
    uint8_t mods = g->modifiers;
    uint8_t btns = g->mouse_buttons;
    memset(g, 0, sizeof *g);

    unsigned count = 0;
    for (unsigned w = 0; w < 4u; ++w) {
        uint64_t bits = keys[w];
        while (bits) {
            unsigned b = 0;
            while (((bits >> b) & 1ULL) == 0ULL) ++b;
            bits &= ~(1ULL << b);
            if (on_key) on_key(ctx, (uint8_t)((w << 6) | b));
            count++;
        }
    }
    if (mods) {
        if (on_mod) on_mod(ctx, mods);
        count++;
    }
    if (btns) {
        if (on_btn) on_btn(ctx, btns);
        count++;
    }
    return count;
}
