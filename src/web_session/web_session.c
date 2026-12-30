#include "vlink_web_session.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include "crypto/noise.h"
#include "monocypher.h"

#define VLINK_WEB_STACK_SCRATCH 4096u

struct vlink_web_session {
    vnoise_hs hs;
    vnoise_cipher send_c;
    vnoise_cipher recv_c;
    uint8_t local_pub[VLINK_WEB_KEY_LEN];
    uint8_t remote_pub[VLINK_WEB_KEY_LEN];
    uint8_t expected_peer_pub[VLINK_WEB_KEY_LEN];
    uint8_t eph_priv[VLINK_WEB_KEY_LEN];
    int has_expected_peer;
    int has_remote_pub;
    int has_eph_priv;
    int initiator;
    int ready;
    int closed;
    uint64_t send_nonce;
    uint64_t max_rn;
    uint64_t replay_win;
};

static int is_nonzero_key(const uint8_t key[VLINK_WEB_KEY_LEN]) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < VLINK_WEB_KEY_LEN; ++i) acc |= key[i];
    return acc != 0;
}

static int fill_csprng(uint8_t *dst, size_t len) {
#if defined(_WIN32)
    NTSTATUS st = BCryptGenRandom(NULL, dst, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return st == 0 ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    size_t off = 0;
    if (fd < 0) return -1;
    while (off < len) {
        ssize_t got = read(fd, dst + off, len - off);
        if (got < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (got == 0) {
            close(fd);
            return -1;
        }
        off += (size_t)got;
    }
    close(fd);
    return 0;
#endif
}

static void put_be64(uint8_t dst[8], uint64_t v) {
    dst[0] = (uint8_t)(v >> 56);
    dst[1] = (uint8_t)(v >> 48);
    dst[2] = (uint8_t)(v >> 40);
    dst[3] = (uint8_t)(v >> 32);
    dst[4] = (uint8_t)(v >> 24);
    dst[5] = (uint8_t)(v >> 16);
    dst[6] = (uint8_t)(v >> 8);
    dst[7] = (uint8_t)(v);
}

static uint64_t get_be64(const uint8_t src[8]) {
    return ((uint64_t)src[0] << 56) | ((uint64_t)src[1] << 48) | ((uint64_t)src[2] << 40) |
           ((uint64_t)src[3] << 32) | ((uint64_t)src[4] << 24) | ((uint64_t)src[5] << 16) |
           ((uint64_t)src[6] << 8) | (uint64_t)src[7];
}

static void wipe_handshake(vlink_web_session *s) {
    crypto_wipe(&s->hs, sizeof(s->hs));
    crypto_wipe(s->eph_priv, sizeof(s->eph_priv));
    s->has_eph_priv = 0;
}

static int verify_peer_pin(const vlink_web_session *s) {
    if (!s->has_expected_peer) return 1;
    if (!s->hs.have_rs) return 0;
    return crypto_verify32(s->hs.rs, s->expected_peer_pub) == 0;
}

static int obtain_eph(vlink_web_session *s, uint8_t out_eph[VLINK_WEB_KEY_LEN]) {
    if (s->has_eph_priv) {
        memcpy(out_eph, s->eph_priv, VLINK_WEB_KEY_LEN);
        crypto_wipe(s->eph_priv, sizeof(s->eph_priv));
        s->has_eph_priv = 0;
        return 0;
    }
    return fill_csprng(out_eph, VLINK_WEB_KEY_LEN);
}

vlink_web_result vlink_web_session_create(const vlink_web_session_options *opts,
                                          vlink_web_session **out) {
    uint8_t eff_psk[VLINK_WEB_KEY_LEN];
    vlink_web_session *s;

    if (!opts || !out || !opts->static_priv) return VLINK_WEB_ERR_INVALID_ARG;
    *out = NULL;
    if (opts->prologue_len > 0 && !opts->prologue) return VLINK_WEB_ERR_INVALID_ARG;

    memset(eff_psk, 0, sizeof(eff_psk));
    if (opts->psk) memcpy(eff_psk, opts->psk, sizeof(eff_psk));

    if (!opts->allow_unauthenticated_peer && !opts->expected_peer_pub && !is_nonzero_key(eff_psk)) {
        crypto_wipe(eff_psk, sizeof(eff_psk));
        return VLINK_WEB_ERR_AUTH_PIN;
    }

    s = (vlink_web_session *)calloc(1, sizeof(*s));
    if (!s) {
        crypto_wipe(eff_psk, sizeof(eff_psk));
        return VLINK_WEB_ERR_INVALID_ARG;
    }

    s->initiator = opts->initiator ? 1 : 0;
    if (opts->expected_peer_pub) {
        memcpy(s->expected_peer_pub, opts->expected_peer_pub, VLINK_WEB_KEY_LEN);
        s->has_expected_peer = 1;
    }
    if (opts->ephemeral_priv) {
        memcpy(s->eph_priv, opts->ephemeral_priv, VLINK_WEB_KEY_LEN);
        s->has_eph_priv = 1;
    }

    vnoise_init(&s->hs, s->initiator, opts->static_priv, eff_psk, opts->prologue,
                opts->prologue_len, s->local_pub);
    crypto_wipe(eff_psk, sizeof(eff_psk));

    *out = s;
    return VLINK_WEB_OK;
}

void vlink_web_session_close(vlink_web_session *s) {
    if (!s || s->closed) return;
    s->closed = 1;
    s->ready = 0;
    wipe_handshake(s);
    crypto_wipe(&s->send_c, sizeof(s->send_c));
    crypto_wipe(&s->recv_c, sizeof(s->recv_c));
}

void vlink_web_session_destroy(vlink_web_session *s) {
    if (!s) return;
    vlink_web_session_close(s);
    crypto_wipe(s->expected_peer_pub, sizeof(s->expected_peer_pub));
    free(s);
}

int vlink_web_session_is_ready(const vlink_web_session *s) {
    return (s && s->ready && !s->closed) ? 1 : 0;
}

int vlink_web_session_is_closed(const vlink_web_session *s) {
    return (!s || s->closed) ? 1 : 0;
}

vlink_web_result vlink_web_session_local_pub(const vlink_web_session *s,
                                             uint8_t out_pub[VLINK_WEB_KEY_LEN]) {
    if (!s || !out_pub) return VLINK_WEB_ERR_INVALID_ARG;
    memcpy(out_pub, s->local_pub, VLINK_WEB_KEY_LEN);
    return VLINK_WEB_OK;
}

vlink_web_result vlink_web_session_remote_pub(const vlink_web_session *s,
                                              uint8_t out_pub[VLINK_WEB_KEY_LEN]) {
    if (!s || !out_pub) return VLINK_WEB_ERR_INVALID_ARG;
    if (!s->has_remote_pub) return VLINK_WEB_ERR_STATE;
    memcpy(out_pub, s->remote_pub, VLINK_WEB_KEY_LEN);
    return VLINK_WEB_OK;
}

vlink_web_result vlink_web_session_write_hs1(vlink_web_session *s, uint8_t *out_frame, size_t cap,
                                             size_t *out_len) {
    uint8_t eph[VLINK_WEB_KEY_LEN];
    size_t body_len = 0;
    int rc;

    if (!s || !out_frame || !out_len) return VLINK_WEB_ERR_INVALID_ARG;
    *out_len = 0;
    if (s->closed) return VLINK_WEB_ERR_CLOSED;
    if (!s->initiator || s->ready || s->hs.step != 0) return VLINK_WEB_ERR_STATE;
    if (cap < 1u + VLINK_WEB_KEY_LEN) return VLINK_WEB_ERR_BUFFER_TOO_SMALL;

    if (obtain_eph(s, eph) != 0) {
        vlink_web_session_close(s);
        return VLINK_WEB_ERR_CRYPTO;
    }

    rc = vnoise_write(&s->hs, eph, NULL, 0, out_frame + 1, cap - 1, &body_len);
    crypto_wipe(eph, sizeof(eph));
    if (rc != 0) {
        vlink_web_session_close(s);
        return VLINK_WEB_ERR_CRYPTO;
    }

    out_frame[0] = VLINK_WEB_FRAME_HS1;
    *out_len = 1u + body_len;
    return VLINK_WEB_OK;
}

vlink_web_result vlink_web_session_feed_handshake(vlink_web_session *s, const uint8_t *in_frame,
                                                  size_t in_len, uint8_t *out_frame, size_t out_cap,
                                                  size_t *out_len) {
    uint8_t kind;
    const uint8_t *body;
    size_t body_len;
    uint8_t pt_dummy[VLINK_NOISE_MAX_MESSAGE];
    size_t pt_len = 0;

    if (!s || !in_frame || !out_len) return VLINK_WEB_ERR_INVALID_ARG;
    *out_len = 0;
    if (s->closed) return VLINK_WEB_ERR_CLOSED;
    if (s->ready) return VLINK_WEB_ERR_STATE;
    if (in_len < 2u || in_len > VLINK_WEB_MAX_FRAME) return VLINK_WEB_ERR_FRAME_LIMIT;

    kind = in_frame[0];
    body = in_frame + 1;
    body_len = in_len - 1;

    if (!s->initiator && kind == VLINK_WEB_FRAME_HS1 && s->hs.step == 0) {
        uint8_t eph[VLINK_WEB_KEY_LEN];
        size_t resp_len = 0;
        if (!out_frame || out_cap < 2u) return VLINK_WEB_ERR_BUFFER_TOO_SMALL;
        if (vnoise_read(&s->hs, body, body_len, pt_dummy, sizeof(pt_dummy), &pt_len) != 0) {
            crypto_wipe(pt_dummy, sizeof(pt_dummy));
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        crypto_wipe(pt_dummy, sizeof(pt_dummy));
        if (obtain_eph(s, eph) != 0) {
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        if (vnoise_write(&s->hs, eph, NULL, 0, out_frame + 1, out_cap - 1, &resp_len) != 0) {
            crypto_wipe(eph, sizeof(eph));
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        crypto_wipe(eph, sizeof(eph));
        out_frame[0] = VLINK_WEB_FRAME_HS2;
        *out_len = 1u + resp_len;
        return VLINK_WEB_OK;
    }

    if (s->initiator && kind == VLINK_WEB_FRAME_HS2 && s->hs.step == 1) {
        size_t resp_len = 0;
        if (!out_frame || out_cap < 2u) return VLINK_WEB_ERR_BUFFER_TOO_SMALL;
        if (vnoise_read(&s->hs, body, body_len, pt_dummy, sizeof(pt_dummy), &pt_len) != 0) {
            crypto_wipe(pt_dummy, sizeof(pt_dummy));
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        crypto_wipe(pt_dummy, sizeof(pt_dummy));
        if (!verify_peer_pin(s)) {
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_AUTH_PIN;
        }
        if (vnoise_write(&s->hs, NULL, NULL, 0, out_frame + 1, out_cap - 1, &resp_len) != 0) {
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        if (vnoise_split(&s->hs, &s->send_c, &s->recv_c) != 0) {
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        if (s->hs.have_rs) {
            memcpy(s->remote_pub, s->hs.rs, VLINK_WEB_KEY_LEN);
            s->has_remote_pub = 1;
        }
        wipe_handshake(s);
        s->ready = 1;
        out_frame[0] = VLINK_WEB_FRAME_HS3;
        *out_len = 1u + resp_len;
        return VLINK_WEB_OK;
    }

    if (!s->initiator && kind == VLINK_WEB_FRAME_HS3 && s->hs.step == 2) {
        if (vnoise_read(&s->hs, body, body_len, pt_dummy, sizeof(pt_dummy), &pt_len) != 0) {
            crypto_wipe(pt_dummy, sizeof(pt_dummy));
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        crypto_wipe(pt_dummy, sizeof(pt_dummy));
        if (!verify_peer_pin(s)) {
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_AUTH_PIN;
        }
        if (vnoise_split(&s->hs, &s->send_c, &s->recv_c) != 0) {
            vlink_web_session_close(s);
            return VLINK_WEB_ERR_CRYPTO;
        }
        if (s->hs.have_rs) {
            memcpy(s->remote_pub, s->hs.rs, VLINK_WEB_KEY_LEN);
            s->has_remote_pub = 1;
        }
        wipe_handshake(s);
        s->ready = 1;
        *out_len = 0;
        return VLINK_WEB_OK;
    }

    vlink_web_session_close(s);
    return VLINK_WEB_ERR_STATE;
}

vlink_web_result vlink_web_session_seal(vlink_web_session *s, uint8_t lane, uint8_t msg_type,
                                        const uint8_t *payload, size_t payload_len,
                                        uint8_t *out_frame, size_t out_cap, size_t *out_len) {
    uint8_t stack_buf[VLINK_WEB_STACK_SCRATCH];
    uint8_t *inner = stack_buf;
    int heap_alloc = 0;
    size_t inner_len;
    size_t ct_len = 0;
    uint64_t nonce;
    int rc;

    if (!s || !out_frame || !out_len) return VLINK_WEB_ERR_INVALID_ARG;
    *out_len = 0;
    if (s->closed) return VLINK_WEB_ERR_CLOSED;
    if (!s->ready) return VLINK_WEB_ERR_STATE;
    if (payload_len > 0 && !payload) return VLINK_WEB_ERR_INVALID_ARG;
    if (payload_len > VLINK_WEB_MAX_PAYLOAD) return VLINK_WEB_ERR_FRAME_LIMIT;
    if (out_cap < payload_len + VLINK_WEB_DATA_OVERHEAD) return VLINK_WEB_ERR_BUFFER_TOO_SMALL;
    if (s->send_nonce == UINT64_MAX) {
        vlink_web_session_close(s);
        return VLINK_WEB_ERR_CRYPTO;
    }

    inner_len = 2u + payload_len;
    if (inner_len > sizeof(stack_buf)) {
        inner = (uint8_t *)malloc(inner_len);
        if (!inner) return VLINK_WEB_ERR_CRYPTO;
        heap_alloc = 1;
    }

    inner[0] = lane;
    inner[1] = msg_type;
    if (payload_len > 0) memcpy(inner + 2, payload, payload_len);

    nonce = s->send_nonce;
    out_frame[0] = VLINK_WEB_FRAME_DATA;
    put_be64(out_frame + 1, nonce);

    rc = vnoise_seal(&s->send_c, nonce, out_frame, 9u, inner, inner_len, out_frame + 9u,
                     out_cap - 9u, &ct_len);
    crypto_wipe(inner, inner_len);
    if (heap_alloc) free(inner);
    if (rc != 0) return VLINK_WEB_ERR_CRYPTO;

    s->send_nonce = nonce + 1u;
    *out_len = 9u + ct_len;
    return VLINK_WEB_OK;
}

vlink_web_result vlink_web_session_open(vlink_web_session *s, const uint8_t *in_frame,
                                        size_t in_len, uint8_t *out_lane, uint8_t *out_msg_type,
                                        uint8_t *out_payload, size_t out_cap,
                                        size_t *out_payload_len) {
    uint8_t stack_buf[VLINK_WEB_STACK_SCRATCH];
    uint8_t *pt = stack_buf;
    int heap_alloc = 0;
    uint64_t nonce;
    size_t expected_payload_len;
    size_t pt_cap;
    size_t pt_len = 0;
    int rc;

    if (!s || !in_frame || !out_lane || !out_msg_type || !out_payload_len) {
        return VLINK_WEB_ERR_INVALID_ARG;
    }
    *out_payload_len = 0;
    if (s->closed) return VLINK_WEB_ERR_CLOSED;
    if (!s->ready) return VLINK_WEB_ERR_STATE;
    if (in_len > VLINK_WEB_MAX_FRAME) return VLINK_WEB_ERR_FRAME_LIMIT;
    if (in_len < VLINK_WEB_DATA_OVERHEAD || in_frame[0] != VLINK_WEB_FRAME_DATA) {
        return VLINK_WEB_ERR_CRYPTO;
    }

    nonce = get_be64(in_frame + 1);
    if (nonce == UINT64_MAX) return VLINK_WEB_ERR_REPLAY;

    if (nonce <= s->max_rn) {
        uint64_t diff = s->max_rn - nonce;
        if (diff >= 64u || ((s->replay_win >> diff) & 1ULL) != 0ULL) {
            return VLINK_WEB_ERR_REPLAY;
        }
    }

    expected_payload_len = in_len - VLINK_WEB_DATA_OVERHEAD;
    if (out_cap < expected_payload_len) {
        *out_payload_len = expected_payload_len;
        return VLINK_WEB_ERR_BUFFER_TOO_SMALL;
    }
    if (expected_payload_len > 0 && !out_payload) return VLINK_WEB_ERR_INVALID_ARG;

    pt_cap = 2u + expected_payload_len;
    if (pt_cap > sizeof(stack_buf)) {
        pt = (uint8_t *)malloc(pt_cap);
        if (!pt) return VLINK_WEB_ERR_CRYPTO;
        heap_alloc = 1;
    }

    rc = vnoise_open(&s->recv_c, nonce, in_frame, 9u, in_frame + 9u, in_len - 9u, pt, pt_cap,
                     &pt_len);
    if (rc != 0 || pt_len < 2u) {
        crypto_wipe(pt, pt_cap);
        if (heap_alloc) free(pt);
        return VLINK_WEB_ERR_CRYPTO;
    }

    if (nonce > s->max_rn) {
        uint64_t shift = nonce - s->max_rn;
        s->replay_win = (shift >= 64u) ? 1ULL : ((s->replay_win << shift) | 1ULL);
        s->max_rn = nonce;
    } else {
        s->replay_win |= (1ULL << (s->max_rn - nonce));
    }

    *out_lane = pt[0];
    *out_msg_type = pt[1];
    *out_payload_len = pt_len - 2u;
    if (*out_payload_len > 0) memcpy(out_payload, pt + 2, *out_payload_len);

    crypto_wipe(pt, pt_cap);
    if (heap_alloc) free(pt);
    return VLINK_WEB_OK;
}
