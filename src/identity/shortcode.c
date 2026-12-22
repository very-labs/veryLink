#include "vlink_shortcode.h"
#include "monocypher.h"
#include <string.h>

/* Standard Crockford Base32 alphabet: 32 unique chars (0-9 + A-Z excluding I, L, O, U) */
static const char k_crockford[32] = {
    '0','1','2','3','4','5','6','7','8','9',
    'A','B','C','D','E','F','G','H','J','K',
    'M','N','P','Q','R','S','T','V','W','X','Y','Z'
};

static int normalize_code(const char *in, vlink_sc_format fmt, char out_norm[9], size_t *out_len) {
    if (!in || !out_norm || !out_len) return -1;
    size_t want = (fmt == VLINK_SC_DIGITS_6) ? 6u : 8u;
    size_t n = 0, scanned = 0;
    for (const char *p = in; *p; ++p) {
        if (++scanned > 32u) return -1; /* Bound separator DoS scan */
        char c = *p;
        if (c == '-' || c == ' ') continue;
        if (n >= want) return -1;
        if (fmt == VLINK_SC_DIGITS_6) {
            if (c < '0' || c > '9') return -1;
            out_norm[n++] = c;
        } else {
            if (c >= 'a' && c <= 'z') c = (char)(c - ('a' - 'A'));
            /* Standard Crockford Base32 human-typo canonicalization */
            if (c == 'O') c = '0';
            else if (c == 'I' || c == 'L') c = '1';
            uint8_t found = 0;
            for (size_t i = 0; i < 32u; ++i) {
                found |= (uint8_t)(k_crockford[i] == c);
            }
            if (!found) return -1;
            out_norm[n++] = c;
        }
    }
    if (n != want) return -1;
    out_norm[n] = '\0';
    *out_len = n;
    return 0;
}

int vlink_sc_derive_psk(const char *user_code, vlink_sc_format fmt,
                        const uint8_t host_id[32], const uint8_t salt[16],
                        uint8_t out_psk[32]) {
    if (!user_code || !host_id || !salt || !out_psk) return -1;
    if (fmt != VLINK_SC_DIGITS_6 && fmt != VLINK_SC_BASE32_8) return -1;
    char norm[9];
    memset(norm, 0, sizeof norm);
    size_t nlen = 0;
    if (normalize_code(user_code, fmt, norm, &nlen) != 0) {
        crypto_wipe(norm, sizeof norm);
        return -1;
    }

    static const uint8_t dom[10] = {'v','l','i','n','k','-','s','c','/','1'};
    uint8_t fmt_b = (uint8_t)fmt;
    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, 32u);
    crypto_blake2b_update(&ctx, dom, sizeof dom);
    crypto_blake2b_update(&ctx, &fmt_b, 1u);
    crypto_blake2b_update(&ctx, host_id, 32u);
    crypto_blake2b_update(&ctx, salt, 16u);
    crypto_blake2b_update(&ctx, (const uint8_t *)norm, nlen);
    crypto_blake2b_final(&ctx, out_psk);
    crypto_wipe(norm, sizeof norm);

    /* Zero-heap 4096-round keyed BLAKE2b stretching (note: short-code verification MUST still
     * run online over an encrypted channel/PAKE so the 3-attempt burn lock protects the code). */
    for (uint32_t r = 0; r < 4096u; ++r) {
        uint8_t ctr[4] = {(uint8_t)(r >> 24), (uint8_t)(r >> 16), (uint8_t)(r >> 8), (uint8_t)r};
        crypto_blake2b_keyed_init(&ctx, 32u, out_psk, 32u);
        crypto_blake2b_update(&ctx, salt, 16u);
        crypto_blake2b_update(&ctx, ctr, 4u);
        crypto_blake2b_final(&ctx, out_psk);
    }
    crypto_wipe(&ctx, sizeof ctx);
    return 0;
}

int vlink_sc_create(vlink_sc_ticket *t, vlink_sc_format fmt,
                    const uint8_t host_id[32], const uint8_t entropy[16], const uint8_t salt[16],
                    uint64_t now_ms, uint64_t ttl_ms,
                    char *out_code, size_t out_code_cap) {
    if (!t || !host_id || !entropy || !salt || !out_code || out_code_cap < 10u) return -1;
    if (fmt != VLINK_SC_DIGITS_6 && fmt != VLINK_SC_BASE32_8) return -1;
    if (ttl_ms == 0ULL) ttl_ms = 120000ULL; /* Default 120s TTL */
    if (ttl_ms > 900000ULL) ttl_ms = 900000ULL; /* Hard cap 15 min for short codes */

    vlink_sc_burn(t);
    if (fmt == VLINK_SC_DIGITS_6) {
        /* Read 64 bits of entropy to keep modulo bias < 2^-44 */
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | (uint64_t)entropy[i];
        uint32_t d = (uint32_t)(v % 1000000ULL);
        out_code[0] = (char)('0' + (d / 100000u) % 10u);
        out_code[1] = (char)('0' + (d / 10000u)  % 10u);
        out_code[2] = (char)('0' + (d / 1000u)   % 10u);
        out_code[3] = '-';
        out_code[4] = (char)('0' + (d / 100u)    % 10u);
        out_code[5] = (char)('0' + (d / 10u)     % 10u);
        out_code[6] = (char)('0' + (d % 10u));
        out_code[7] = '\0';
    } else {
        /* 8 Crockford Base32 chars = exact 40 bits (5 bits/char, zero bias) */
        uint64_t bits = 0;
        for (int i = 0; i < 5; ++i) bits = (bits << 8) | (uint64_t)entropy[i];
        out_code[0] = k_crockford[(bits >> 35) & 31u];
        out_code[1] = k_crockford[(bits >> 30) & 31u];
        out_code[2] = k_crockford[(bits >> 25) & 31u];
        out_code[3] = k_crockford[(bits >> 20) & 31u];
        out_code[4] = '-';
        out_code[5] = k_crockford[(bits >> 15) & 31u];
        out_code[6] = k_crockford[(bits >> 10) & 31u];
        out_code[7] = k_crockford[(bits >> 5)  & 31u];
        out_code[8] = k_crockford[bits & 31u];
        out_code[9] = '\0';
    }

    memcpy(t->host_id, host_id, 32u);
    memcpy(t->salt, salt, 16u);
    if (vlink_sc_derive_psk(out_code, fmt, host_id, salt, t->psk) != 0) {
        crypto_wipe(out_code, out_code_cap);
        vlink_sc_burn(t);
        return -1;
    }
    t->created_ms = now_ms;
    t->expires_ms = (ttl_ms > UINT64_MAX - now_ms) ? UINT64_MAX : (now_ms + ttl_ms);
    t->failed_attempts = 0;
    t->max_attempts = VLINK_SC_MAX_ATTEMPTS;
    t->active = 1;
    return 0;
}

void vlink_sc_burn(vlink_sc_ticket *t) {
    if (!t) return;
    crypto_wipe(t->psk, sizeof t->psk);
    crypto_wipe(t->salt, sizeof t->salt);
    memset(t, 0, sizeof *t);
}

int vlink_sc_verify_and_consume(vlink_sc_ticket *t, const uint8_t candidate_psk[32], uint64_t now_ms) {
    if (!t || !candidate_psk || !t->active) return -1;
    if (now_ms < t->created_ms || now_ms >= t->expires_ms) {
        vlink_sc_burn(t);
        return -1;
    }
    uint8_t limit = t->max_attempts ? t->max_attempts : VLINK_SC_MAX_ATTEMPTS;
    if (limit > 10u) limit = 10u; /* Hard upper clamp against accidental/malicious override */
    if (t->failed_attempts >= limit) {
        vlink_sc_burn(t);
        return -1;
    }
    if (crypto_verify32(t->psk, candidate_psk) == 0) {
        /* Single-use: wipe & deactivate immediately on successful authentication */
        vlink_sc_burn(t);
        return 0;
    }
    t->failed_attempts++;
    if (t->failed_attempts >= limit) {
        vlink_sc_burn(t);
    }
    return -1;
}
