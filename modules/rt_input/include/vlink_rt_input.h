#ifndef VLINK_RT_INPUT_H
#define VLINK_RT_INPUT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Real-time voice & remote input semantics (docs/31 §2.2):
 *  1. 16 kHz mono PCM16 audio aging queue: caps backlog at max_age_us (default 1.0s),
 *     dropping oldest frames down to target_age_us (0.5s) while monotonically advancing
 *     `seq` so the receiver ASR inserts exact silence without accumulating latency.
 *  2. Pointer coalescer + stop-realign scheduler: accumulates absolute (x_total, y_total)
 *     and schedules trailing re-transmits at +8 ms and +24 ms after motion stops.
 *  3. Input safety guard: tracks pressed keys/modifiers/mouse buttons and synthesizes
 *     guaranteed ReleaseAll on disconnect or app backgrounding so no key ever sticks. */

#define VLINK_RT_AUDIO_MAX_SAMPLES 320u /* 20 ms at 16 kHz mono PCM16 */
#define VLINK_RT_AUDIO_QUEUE_CAP   64u  /* 1.28 s ring capacity */

typedef struct vlink_rt_audio_frame {
    uint64_t capture_us;
    uint32_t seq;
    uint16_t samples;
    int16_t pcm[VLINK_RT_AUDIO_MAX_SAMPLES];
} vlink_rt_audio_frame;

typedef struct vlink_rt_audio_queue {
    vlink_rt_audio_frame ring[VLINK_RT_AUDIO_QUEUE_CAP];
    uint32_t head;
    uint32_t count;
    uint32_t next_seq;
    uint64_t dropped_frames;
    uint64_t max_age_us;    /* Default 1000000 us (1.0 s) */
    uint64_t target_age_us; /* Default  500000 us (0.5 s) */
} vlink_rt_audio_queue;

void vlink_rt_audio_init(vlink_rt_audio_queue *q, uint64_t max_age_us, uint64_t target_age_us);
/* Push one PCM16 frame (1..320 samples); returns 0 on success, -1 on invalid args. */
int vlink_rt_audio_push(vlink_rt_audio_queue *q, uint64_t capture_us,
                        const int16_t *pcm, uint16_t samples);
/* Pop oldest surviving frame into `out`; returns 1 if popped, 0 if empty. */
int vlink_rt_audio_pop(vlink_rt_audio_queue *q, vlink_rt_audio_frame *out);

/* Pointer accumulator with +8ms / +24ms stop-realign tail retransmission */
typedef struct vlink_rt_pointer {
    int64_t x_total;
    int64_t y_total;
    uint64_t last_move_ms;
    uint8_t tail_stage; /* 0 = idle, 1 = waiting +8ms tail, 2 = waiting +24ms tail */
} vlink_rt_pointer;

void vlink_rt_pointer_init(vlink_rt_pointer *p);
void vlink_rt_pointer_add(vlink_rt_pointer *p, int32_t dx, int32_t dy, uint64_t now_ms);
/* Returns 1 when a trailing stop-realign packet should be emitted at `now_ms`. */
int vlink_rt_pointer_poll_tail(vlink_rt_pointer *p, uint64_t now_ms,
                               int64_t *out_x, int64_t *out_y);

/* Input safety guard: tracks held HID keys (0..255), modifiers (8-bit), mouse buttons (8-bit). */
typedef struct vlink_input_guard {
    uint64_t keys_bitmap[4]; /* 256 HID keycodes */
    uint8_t modifiers;
    uint8_t mouse_buttons;
} vlink_input_guard;

typedef void (*vlink_release_key_fn)(void *ctx, uint8_t keycode);
typedef void (*vlink_release_mod_fn)(void *ctx, uint8_t mod_mask);
typedef void (*vlink_release_btn_fn)(void *ctx, uint8_t btn_mask);

void vlink_input_guard_init(vlink_input_guard *g);
void vlink_input_guard_key(vlink_input_guard *g, uint8_t keycode, int down);
void vlink_input_guard_mod(vlink_input_guard *g, uint8_t mod_mask, int down);
void vlink_input_guard_button(vlink_input_guard *g, uint8_t btn_mask, int down);
int vlink_input_guard_any_held(const vlink_input_guard *g);
/* Release every currently held key, modifier, and mouse button via callbacks and clear state.
 * Returns total number of synthesized release actions. */
unsigned vlink_input_guard_release_all(vlink_input_guard *g, void *ctx,
                                       vlink_release_key_fn on_key,
                                       vlink_release_mod_fn on_mod,
                                       vlink_release_btn_fn on_btn);

#ifdef __cplusplus
}
#endif
#endif
