#include "crypto/noise.h"

#include <string.h>

#include "monocypher.h"

#define BLOCK 128u
#define PROTOCOL_NAME "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b"

static void wipe(void *p, size_t n) { crypto_wipe(p, n); }

static void hash64(uint8_t out[VLINK_NOISE_HASH], const uint8_t *data, size_t len) {
    crypto_blake2b(out, VLINK_NOISE_HASH, data, len);
}

static void hash2(uint8_t out[VLINK_NOISE_HASH], const uint8_t *a, size_t alen, const uint8_t *b,
                  size_t blen) {
    uint8_t buf[BLOCK + VLINK_NOISE_MAX_MESSAGE];
    if (alen + blen > sizeof buf) return;
    memcpy(buf, a, alen);
    memcpy(buf + alen, b, blen);
    hash64(out, buf, alen + blen);
}

/* HMAC-BLAKE2b-512 (RFC 2104, block 128) — not BLAKE2b's native keyed mode. */
static void hmac(uint8_t out[VLINK_NOISE_HASH], const uint8_t *key, size_t klen,
                 const uint8_t *data, size_t dlen) {
    uint8_t k[BLOCK];
    uint8_t ipad[BLOCK];
    uint8_t opad[BLOCK];
    uint8_t inner[VLINK_NOISE_HASH];
    size_t i;

    memset(k, 0, sizeof k);
    if (klen > BLOCK) {
        hash64(k, key, klen);
    } else if (klen > 0) {
        memcpy(k, key, klen);
    }
    for (i = 0; i < BLOCK; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36u);
        opad[i] = (uint8_t)(k[i] ^ 0x5cu);
    }
    /* inner = H(ipad || data) */
    {
        uint8_t buf[BLOCK + VLINK_NOISE_MAX_MESSAGE];
        if (dlen > VLINK_NOISE_MAX_MESSAGE) dlen = VLINK_NOISE_MAX_MESSAGE;
        memcpy(buf, ipad, BLOCK);
        memcpy(buf + BLOCK, data, dlen);
        hash64(inner, buf, BLOCK + dlen);
        wipe(buf, sizeof buf);
    }
    {
        uint8_t buf[BLOCK + VLINK_NOISE_HASH];
        memcpy(buf, opad, BLOCK);
        memcpy(buf + BLOCK, inner, VLINK_NOISE_HASH);
        hash64(out, buf, sizeof buf);
        wipe(buf, sizeof buf);
    }
    wipe(k, sizeof k);
    wipe(ipad, sizeof ipad);
    wipe(opad, sizeof opad);
    wipe(inner, sizeof inner);
}

/* The framework's HKDF: up to three outputs chained off one extract. */
static void hkdf(const uint8_t ck[VLINK_NOISE_HASH], const uint8_t *ikm, size_t ikm_len,
                 uint8_t out1[VLINK_NOISE_HASH], uint8_t out2[VLINK_NOISE_HASH],
                 uint8_t out3[VLINK_NOISE_HASH]) {
    uint8_t temp[VLINK_NOISE_HASH];
    uint8_t next[VLINK_NOISE_HASH + 1];
    const uint8_t one = 0x01;
    const uint8_t two = 0x02;
    const uint8_t three = 0x03;

    hmac(temp, ck, VLINK_NOISE_HASH, ikm, ikm_len);
    hmac(out1, temp, VLINK_NOISE_HASH, &one, 1);
    memcpy(next, out1, VLINK_NOISE_HASH);
    next[VLINK_NOISE_HASH] = two;
    hmac(out2, temp, VLINK_NOISE_HASH, next, sizeof next);
    if (out3) {
        memcpy(next, out2, VLINK_NOISE_HASH);
        next[VLINK_NOISE_HASH] = three;
        hmac(out3, temp, VLINK_NOISE_HASH, next, sizeof next);
    }
    wipe(temp, sizeof temp);
    wipe(next, sizeof next);
}

static void mix_hash(vnoise_hs *hs, const uint8_t *data, size_t len) {
    uint8_t out[VLINK_NOISE_HASH];
    hash2(out, hs->h, VLINK_NOISE_HASH, data, len);
    memcpy(hs->h, out, sizeof out);
}

static void cipher_init(vnoise_cipher *c, const uint8_t key[VLINK_NOISE_KEY]) {
    memcpy(c->k, key, VLINK_NOISE_KEY);
    c->n = 0;
    c->has_key = 1;
}

static void nonce_of(uint64_t n, uint8_t nonce[12]) {
    int i;
    memset(nonce, 0, 12);
    for (i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(n >> (8 * i));
}

static void mix_key(vnoise_hs *hs, const uint8_t *ikm, size_t ikm_len) {
    uint8_t ck[VLINK_NOISE_HASH];
    uint8_t temp_k[VLINK_NOISE_HASH];
    hkdf(hs->ck, ikm, ikm_len, ck, temp_k, NULL);
    memcpy(hs->ck, ck, sizeof ck);
    cipher_init(&hs->c, temp_k);
    wipe(ck, sizeof ck);
    wipe(temp_k, sizeof temp_k);
}

static void mix_key_and_hash(vnoise_hs *hs, const uint8_t *ikm, size_t ikm_len) {
    uint8_t ck[VLINK_NOISE_HASH];
    uint8_t temp_h[VLINK_NOISE_HASH];
    uint8_t temp_k[VLINK_NOISE_HASH];
    hkdf(hs->ck, ikm, ikm_len, ck, temp_h, temp_k);
    memcpy(hs->ck, ck, sizeof ck);
    mix_hash(hs, temp_h, sizeof temp_h);
    cipher_init(&hs->c, temp_k);
    wipe(ck, sizeof ck);
    wipe(temp_h, sizeof temp_h);
    wipe(temp_k, sizeof temp_k);
}

static int encrypt_and_hash(vnoise_hs *hs, const uint8_t *pt, size_t len, uint8_t *out,
                            size_t cap, size_t *out_len) {
    if (!hs->c.has_key) {
        if (cap < len) return -1;
        memcpy(out, pt, len);
        *out_len = len;
    } else {
        if (cap < len + VLINK_NOISE_TAG) return -1;
        {
            crypto_aead_ctx ctx;
            uint8_t nonce[12];
            nonce_of(hs->c.n, nonce);
            /* A fresh context per message: Monocypher's incremental AEAD
             * ratchets its key between writes, which is not our model. */
            crypto_aead_init_ietf(&ctx, hs->c.k, nonce);
            crypto_aead_write(&ctx, out, out + len, hs->h, VLINK_NOISE_HASH, pt, len);
            crypto_wipe(&ctx, sizeof ctx);
        }
        hs->c.n++;
        *out_len = len + VLINK_NOISE_TAG;
    }
    mix_hash(hs, out, *out_len);
    return 0;
}

static int decrypt_and_hash(vnoise_hs *hs, const uint8_t *ct, size_t len, uint8_t *out,
                            size_t cap, size_t *out_len) {
    if (!hs->c.has_key) {
        if (cap < len) return -1;
        memcpy(out, ct, len);
        *out_len = len;
    } else {
        size_t text;
        if (len < VLINK_NOISE_TAG) return -1;
        text = len - VLINK_NOISE_TAG;
        if (cap < text) return -1;
        {
            crypto_aead_ctx ctx;
            uint8_t nonce[12];
            int bad;
            nonce_of(hs->c.n, nonce);
            crypto_aead_init_ietf(&ctx, hs->c.k, nonce);
            bad = crypto_aead_read(&ctx, out, ct + text, hs->h, VLINK_NOISE_HASH, ct, text);
            crypto_wipe(&ctx, sizeof ctx);
            if (bad) return -1;
        }
        hs->c.n++;
        *out_len = text;
    }
    mix_hash(hs, ct, len);
    return 0;
}

/* RFC 7748 §6.1: reject all-zero shared secret from low-order Curve25519 points in constant time. */
static int dh(uint8_t out[VLINK_NOISE_KEY], const uint8_t priv[VLINK_NOISE_KEY],
              const uint8_t pub[VLINK_NOISE_KEY]) {
    uint8_t acc = 0;
    crypto_x25519(out, priv, pub);
    for (size_t i = 0; i < VLINK_NOISE_KEY; ++i) acc |= out[i];
    if (acc == 0) {
        wipe(out, VLINK_NOISE_KEY);
        return -1;
    }
    return 0;
}

void vnoise_init(vnoise_hs *hs, int initiator, const uint8_t s_priv[VLINK_NOISE_KEY],
                 const uint8_t *psk, const uint8_t *prologue, size_t prologue_len,
                 uint8_t *s_pub_out) {
    memset(hs, 0, sizeof *hs);
    hs->initiator = initiator;
    if (s_priv) {
        memcpy(hs->s_priv, s_priv, VLINK_NOISE_KEY);
        crypto_x25519_public_key(hs->s_pub, s_priv);
        if (s_pub_out) memcpy(s_pub_out, hs->s_pub, VLINK_NOISE_KEY);
    }
    if (psk) {
        memcpy(hs->psk, psk, VLINK_NOISE_KEY);
        hs->psk_set = 1;
    }
    /* h = protocol name padded with zeros */
    memset(hs->h, 0, sizeof hs->h);
    memcpy(hs->h, PROTOCOL_NAME, sizeof PROTOCOL_NAME - 1);
    memset(hs->ck, 0, sizeof hs->ck);
    memcpy(hs->ck, PROTOCOL_NAME, sizeof PROTOCOL_NAME - 1);
    mix_hash(hs, prologue, prologue_len);
}

int vnoise_write(vnoise_hs *hs, const uint8_t *eph, const uint8_t *payload, size_t payload_len,
                 uint8_t *out, size_t cap, size_t *out_len) {
    size_t pos = 0;
    size_t n = 0;
    int msg = hs->step + 1;
    if (msg > 3) return -1;

    /* Operate on a temporary copy and commit atomically on success so errors never corrupt state. */
    vnoise_hs tmp = *hs;
    int rc = -1;

    if (msg == 1) {
        if (!eph) goto done;
        memcpy(tmp.e_priv, eph, VLINK_NOISE_KEY);
        crypto_x25519_public_key(tmp.e_pub, tmp.e_priv);
        tmp.have_e = 1;
        if (cap < pos + 32) goto done;
        memcpy(out + pos, tmp.e_pub, 32);
        pos += 32;
        mix_hash(&tmp, tmp.e_pub, 32);
        if (tmp.psk_set) mix_key(&tmp, tmp.e_pub, 32);
        if (encrypt_and_hash(&tmp, payload, payload_len, out + pos, cap - pos, &n) != 0) goto done;
        pos += n;
    } else if (msg == 2) {
        uint8_t shared[VLINK_NOISE_KEY];
        if (!eph || !tmp.have_re) goto done;
        memcpy(tmp.e_priv, eph, VLINK_NOISE_KEY);
        crypto_x25519_public_key(tmp.e_pub, tmp.e_priv);
        if (cap < pos + 32) goto done;
        memcpy(out + pos, tmp.e_pub, 32);
        pos += 32;
        mix_hash(&tmp, tmp.e_pub, 32);
        if (tmp.psk_set) mix_key(&tmp, tmp.e_pub, 32);
        if (dh(shared, tmp.e_priv, tmp.re) != 0) goto done;
        mix_key(&tmp, shared, sizeof shared);
        wipe(shared, sizeof shared);
        if (encrypt_and_hash(&tmp, tmp.s_pub, 32, out + pos, cap - pos, &n) != 0) goto done;
        pos += n;
        if (dh(shared, tmp.s_priv, tmp.re) != 0) goto done;
        mix_key(&tmp, shared, sizeof shared);
        wipe(shared, sizeof shared);
        if (encrypt_and_hash(&tmp, payload, payload_len, out + pos, cap - pos, &n) != 0) goto done;
        pos += n;
    } else {
        uint8_t shared[VLINK_NOISE_KEY];
        if (!tmp.have_re) goto done;
        if (encrypt_and_hash(&tmp, tmp.s_pub, 32, out + pos, cap - pos, &n) != 0) goto done;
        pos += n;
        if (dh(shared, tmp.s_priv, tmp.re) != 0) goto done;
        mix_key(&tmp, shared, sizeof shared);
        wipe(shared, sizeof shared);
        if (tmp.psk_set) mix_key_and_hash(&tmp, tmp.psk, VLINK_NOISE_KEY);
        if (encrypt_and_hash(&tmp, payload, payload_len, out + pos, cap - pos, &n) != 0) goto done;
        pos += n;
    }
    tmp.step = msg;
    *hs = tmp;
    *out_len = pos;
    rc = 0;
done:
    wipe(&tmp, sizeof tmp);
    return rc;
}

int vnoise_read(vnoise_hs *hs, const uint8_t *msg, size_t len, uint8_t *out, size_t cap,
                size_t *out_len) {
    size_t pos = 0;
    size_t n = 0;
    int step = hs->step + 1;
    if (step > 3 || len > VLINK_NOISE_MAX_MESSAGE) return -1;

    /* Operate on a temporary copy so spoofed/corrupted UDP packets NEVER poison live handshake state. */
    vnoise_hs tmp = *hs;
    int rc = -1;

    if (step == 1) {
        if (len < 32) goto done;
        if (tmp.psk_set && len < 32 + VLINK_NOISE_TAG) goto done;
        memcpy(tmp.re, msg, 32);
        tmp.have_re = 1;
        pos += 32;
        mix_hash(&tmp, tmp.re, 32);
        if (tmp.psk_set) mix_key(&tmp, tmp.re, 32);
        if (decrypt_and_hash(&tmp, msg + pos, len - pos, out, cap, &n) != 0) goto done;
    } else if (step == 2) {
        uint8_t shared[VLINK_NOISE_KEY];
        if (len < 32 + 32 + VLINK_NOISE_TAG + VLINK_NOISE_TAG) goto done;
        memcpy(tmp.re, msg, 32);
        tmp.have_re = 1;
        pos += 32;
        mix_hash(&tmp, tmp.re, 32);
        if (tmp.psk_set) mix_key(&tmp, tmp.re, 32);
        if (dh(shared, tmp.e_priv, tmp.re) != 0) goto done;
        mix_key(&tmp, shared, sizeof shared);
        wipe(shared, sizeof shared);
        {
            uint8_t rs[32];
            if (decrypt_and_hash(&tmp, msg + pos, 32 + VLINK_NOISE_TAG, rs, sizeof rs, &n) != 0)
                goto done;
            memcpy(tmp.rs, rs, 32);
            wipe(rs, sizeof rs);
        }
        tmp.have_rs = 1;
        pos += 32 + VLINK_NOISE_TAG;
        if (dh(shared, tmp.e_priv, tmp.rs) != 0) goto done;
        mix_key(&tmp, shared, sizeof shared);
        wipe(shared, sizeof shared);
        if (decrypt_and_hash(&tmp, msg + pos, len - pos, out, cap, &n) != 0) goto done;
    } else {
        uint8_t shared[VLINK_NOISE_KEY];
        if (len < 32 + VLINK_NOISE_TAG + VLINK_NOISE_TAG) goto done;
        {
            uint8_t rs[32];
            if (decrypt_and_hash(&tmp, msg + pos, 32 + VLINK_NOISE_TAG, rs, sizeof rs, &n) != 0)
                goto done;
            memcpy(tmp.rs, rs, 32);
            wipe(rs, sizeof rs);
        }
        tmp.have_rs = 1;
        pos += 32 + VLINK_NOISE_TAG;
        if (dh(shared, tmp.e_priv, tmp.rs) != 0) goto done;
        mix_key(&tmp, shared, sizeof shared);
        wipe(shared, sizeof shared);
        if (tmp.psk_set) mix_key_and_hash(&tmp, tmp.psk, VLINK_NOISE_KEY);
        if (decrypt_and_hash(&tmp, msg + pos, len - pos, out, cap, &n) != 0) goto done;
    }
    tmp.step = step;
    *hs = tmp;
    *out_len = n;
    rc = 0;
done:
    wipe(&tmp, sizeof tmp);
    return rc;
}

int vnoise_split(vnoise_hs *hs, vnoise_cipher *send, vnoise_cipher *recv) {
    uint8_t k1[VLINK_NOISE_HASH];
    uint8_t k2[VLINK_NOISE_HASH];

    if (hs->step != 3) return -1;
    hkdf(hs->ck, NULL, 0, k1, k2, NULL);
    /* The reference vector set (noiseprotocol) gives the initiator the
     * *second* output as its sending key; matching it is what makes the
     * transport messages in peerlink_v2_golden.txt line up. */
    if (hs->initiator) {
        cipher_init(send, k2);
        cipher_init(recv, k1);
    } else {
        cipher_init(send, k1);
        cipher_init(recv, k2);
    }
    wipe(k1, sizeof k1);
    wipe(k2, sizeof k2);
    return 0;
}

int vnoise_export(const vnoise_hs *hs, const uint8_t *label, size_t label_len,
                  uint8_t out[VLINK_NOISE_KEY]) {
    uint8_t prk[VLINK_NOISE_HASH];
    uint8_t okm[VLINK_NOISE_HASH];
    const uint8_t one = 0x01;

    if (hs->step != 3) return -1;
    hmac(prk, hs->ck, VLINK_NOISE_HASH, label, label_len);
    hmac(okm, prk, VLINK_NOISE_HASH, &one, 1);
    memcpy(out, okm, VLINK_NOISE_KEY);
    wipe(prk, sizeof prk);
    wipe(okm, sizeof okm);
    return 0;
}

void vnoise_handshake_hash(const vnoise_hs *hs, uint8_t out[VLINK_NOISE_HASH]) {
    memcpy(out, hs->h, VLINK_NOISE_HASH);
}

int vnoise_encrypt(vnoise_cipher *c, const uint8_t *ad, size_t ad_len, const uint8_t *pt,
                   size_t pt_len, uint8_t *out, size_t cap, size_t *out_len) {
    crypto_aead_ctx ctx;
    uint8_t nonce[12];

    if (!c->has_key || cap < pt_len + VLINK_NOISE_TAG) return -1;
    nonce_of(c->n, nonce);
    crypto_aead_init_ietf(&ctx, c->k, nonce);
    crypto_aead_write(&ctx, out, out + pt_len, ad, ad_len, pt, pt_len);
    crypto_wipe(&ctx, sizeof ctx);
    c->n++;
    *out_len = pt_len + VLINK_NOISE_TAG;
    return 0;
}

int vnoise_decrypt(vnoise_cipher *c, const uint8_t *ad, size_t ad_len, const uint8_t *ct,
                   size_t ct_len, uint8_t *out, size_t cap, size_t *out_len) {
    crypto_aead_ctx ctx;
    uint8_t nonce[12];
    size_t text;
    int bad;

    if (!c->has_key || ct_len < VLINK_NOISE_TAG) return -1;
    text = ct_len - VLINK_NOISE_TAG;
    if (cap < text) return -1;
    nonce_of(c->n, nonce);
    crypto_aead_init_ietf(&ctx, c->k, nonce);
    bad = crypto_aead_read(&ctx, out, ct + text, ad, ad_len, ct, text);
    crypto_wipe(&ctx, sizeof ctx);
    if (bad) return -1;
    c->n++;
    *out_len = text;
    return 0;
}

int vnoise_seal(const vnoise_cipher *c, uint64_t n, const uint8_t *ad, size_t ad_len,
                const uint8_t *pt, size_t pt_len, uint8_t *out, size_t cap, size_t *out_len) {
    crypto_aead_ctx ctx;
    uint8_t nonce[12];

    if (!c->has_key || cap < pt_len + VLINK_NOISE_TAG) return -1;
    nonce_of(n, nonce);
    crypto_aead_init_ietf(&ctx, c->k, nonce);
    crypto_aead_write(&ctx, out, out + pt_len, ad, ad_len, pt, pt_len);
    crypto_wipe(&ctx, sizeof ctx);
    *out_len = pt_len + VLINK_NOISE_TAG;
    return 0;
}

int vnoise_open(const vnoise_cipher *c, uint64_t n, const uint8_t *ad, size_t ad_len,
                const uint8_t *ct, size_t ct_len, uint8_t *out, size_t cap, size_t *out_len) {
    crypto_aead_ctx ctx;
    uint8_t nonce[12];
    size_t text;
    int bad;

    if (!c->has_key || ct_len < VLINK_NOISE_TAG) return -1;
    text = ct_len - VLINK_NOISE_TAG;
    if (cap < text) return -1;
    nonce_of(n, nonce);
    crypto_aead_init_ietf(&ctx, c->k, nonce);
    bad = crypto_aead_read(&ctx, out, ct + text, ad, ad_len, ct, text);
    crypto_wipe(&ctx, sizeof ctx);
    if (bad) return -1;
    *out_len = text;
    return 0;
}
