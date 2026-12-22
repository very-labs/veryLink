#ifndef VLINK_CRYPTO_NOISE_H
#define VLINK_CRYPTO_NOISE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b (revision 34), enough of it for
 * veryLink: XX so neither side has to be known in advance, psk3 so the four
 * pairing modes share one handshake.
 *
 * Ephemeral keys are supplied by the caller (deterministic in tests, from the
 * platform CSPRNG in a node) and static keys come from the identity store.
 * Everything else — chaining key, cipher state, handshake hash — lives in
 * vnoise_hs.
 */

#define VLINK_NOISE_HASH 64
#define VLINK_NOISE_KEY 32
#define VLINK_NOISE_TAG 16
#define VLINK_NOISE_MAX_MESSAGE 4096

typedef struct vnoise_cipher {
    uint8_t k[VLINK_NOISE_KEY];
    uint64_t n;
    int has_key;
} vnoise_cipher;

typedef struct vnoise_hs {
    uint8_t ck[VLINK_NOISE_HASH];
    uint8_t h[VLINK_NOISE_HASH];
    vnoise_cipher c;

    int initiator;
    int step; /* 0 before the first message, 1..3 after each write/read */
    int psk_set;
    uint8_t psk[VLINK_NOISE_KEY];

    uint8_t s_priv[VLINK_NOISE_KEY];
    uint8_t s_pub[VLINK_NOISE_KEY];
    uint8_t e_priv[VLINK_NOISE_KEY];
    uint8_t e_pub[VLINK_NOISE_KEY];
    uint8_t re[VLINK_NOISE_KEY];
    uint8_t rs[VLINK_NOISE_KEY];
    int have_e, have_re, have_rs;
} vnoise_hs;

/* psk is 32 bytes or NULL (all-zero psk is what the paired/compare modes use;
 * pass a pointer to 32 zero bytes rather than NULL for those). */
void vnoise_init(vnoise_hs *hs, int initiator, const uint8_t s_priv[VLINK_NOISE_KEY],
                 const uint8_t *psk, const uint8_t *prologue, size_t prologue_len,
                 uint8_t *s_pub_out);

/*
 * Writes the next handshake message. `eph` must be 32 random bytes when this
 * message starts with "e" (messages 1 and 2), ignored otherwise. The payload
 * may be NULL/0. Returns 0 and stores the message in out.
 */
int vnoise_write(vnoise_hs *hs, const uint8_t *eph, const uint8_t *payload, size_t payload_len,
                 uint8_t *out, size_t cap, size_t *out_len);

/* Reads one handshake message; writes the decrypted payload into out. */
int vnoise_read(vnoise_hs *hs, const uint8_t *msg, size_t len, uint8_t *out, size_t cap,
                size_t *out_len);

/* After the third message: two cipher states, sender and receiver. */
int vnoise_split(vnoise_hs *hs, vnoise_cipher *send, vnoise_cipher *recv);

/* Secret exporter used for path keys (see docs/03 §3.2). */
int vnoise_export(const vnoise_hs *hs, const uint8_t *label, size_t label_len,
                  uint8_t out[VLINK_NOISE_KEY]);

/* Handshake hash, for transcript bindings and tests. */
void vnoise_handshake_hash(const vnoise_hs *hs, uint8_t out[VLINK_NOISE_HASH]);

int vnoise_encrypt(vnoise_cipher *c, const uint8_t *ad, size_t ad_len, const uint8_t *pt,
                   size_t pt_len, uint8_t *out, size_t cap, size_t *out_len);
int vnoise_decrypt(vnoise_cipher *c, const uint8_t *ad, size_t ad_len, const uint8_t *ct,
                   size_t ct_len, uint8_t *out, size_t cap, size_t *out_len);

/* Packet protection with an explicit nonce, so the wire packet number is the
 * nonce and replay protection can be built on pn instead of a hidden counter. */
int vnoise_seal(const vnoise_cipher *c, uint64_t n, const uint8_t *ad, size_t ad_len,
                const uint8_t *pt, size_t pt_len, uint8_t *out, size_t cap, size_t *out_len);
int vnoise_open(const vnoise_cipher *c, uint64_t n, const uint8_t *ad, size_t ad_len,
                const uint8_t *ct, size_t ct_len, uint8_t *out, size_t cap, size_t *out_len);

#endif
