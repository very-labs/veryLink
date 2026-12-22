#include "vlink_handoff.h"
#include "monocypher.h"
#include <string.h>

static const uint8_t k_handoff_v1_magic[4] = {'V', 'L', 'H', '1'};
static const uint8_t k_handoff_v2_magic[4] = {'V', 'L', 'H', '2'};
static const uint8_t k_handoff_v1_domain[] = "vlink-handoff-v1";
static const uint8_t k_handoff_v2_domain[] = "vlink-handoff-eddsa-v2";

static int is_nonzero_bytes(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc != 0;
}

static int is_hex64(const char *s) {
    if (!s) return 0;
    for (int i = 0; i < 64; ++i) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return 0;
    }
    return s[64] == '\0';
}

static int is_valid_token_bytes(const uint8_t *p, size_t len) {
    if (!p || len == 0) return 0;
    for (size_t i = 0; i < len; ++i) {
        if (p[i] < 0x21u || p[i] >= 0x7fu) return 0;
    }
    return 1;
}

static int is_valid_role_bytes(const uint8_t *p, size_t len) {
    if (!p) return 0;
    if (len == 5 && memcmp(p, "guest", 5) == 0) return 1;
    if (len == 6 && memcmp(p, "member", 6) == 0) return 1;
    if (len == 8 && memcmp(p, "operator", 8) == 0) return 1;
    if (len == 5 && memcmp(p, "admin", 5) == 0) return 1;
    return 0;
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

static int encode_body(const vlink_handoff_token *token, const uint8_t magic[4], size_t trailer_len,
                       uint8_t *out_wire, size_t out_cap, size_t *out_body_len) {
    if (!token || !out_wire || !out_body_len) return -1;
    size_t slen = strnlen(token->service, sizeof token->service);
    size_t rlen = strnlen(token->role, sizeof token->role);
    if (slen == 0 || slen >= sizeof token->service ||
        !is_valid_token_bytes((const uint8_t *)token->service, slen) ||
        !is_valid_role_bytes((const uint8_t *)token->role, rlen) ||
        !is_hex64(token->target_pub) || !is_hex64(token->client_pub) ||
        token->expires_ms <= token->issued_ms ||
        (token->expires_ms - token->issued_ms) > 3600000ULL ||
        token->cand_count == 0 || token->cand_count > VLINK_HANDOFF_MAX_CANDS) {
        return -1;
    }

    size_t need = 151u + slen + rlen;
    for (uint8_t i = 0; i < token->cand_count; ++i) {
        size_t hlen = strnlen(token->cands[i].host, sizeof token->cands[i].host);
        if (hlen == 0 || hlen >= sizeof token->cands[i].host ||
            !is_valid_token_bytes((const uint8_t *)token->cands[i].host, hlen) ||
            token->cands[i].tier > 3u || token->cands[i].port == 0) {
            return -1;
        }
        need += 4u + hlen;
    }
    if (need + trailer_len > out_cap || need + trailer_len > VLINK_HANDOFF_MAX_WIRE) return -1;

    size_t pos = 0;
    memcpy(out_wire + pos, magic, 4); pos += 4;
    put_be64(out_wire + pos, token->issued_ms); pos += 8;
    put_be64(out_wire + pos, token->expires_ms); pos += 8;
    memcpy(out_wire + pos, token->target_pub, 64); pos += 64;
    memcpy(out_wire + pos, token->client_pub, 64); pos += 64;
    out_wire[pos++] = (uint8_t)slen;
    out_wire[pos++] = (uint8_t)rlen;
    out_wire[pos++] = token->cand_count;
    memcpy(out_wire + pos, token->service, slen); pos += slen;
    memcpy(out_wire + pos, token->role, rlen); pos += rlen;
    for (uint8_t i = 0; i < token->cand_count; ++i) {
        size_t hlen = strlen(token->cands[i].host);
        out_wire[pos++] = token->cands[i].tier;
        put_be16(out_wire + pos, token->cands[i].port); pos += 2;
        out_wire[pos++] = (uint8_t)hlen;
        memcpy(out_wire + pos, token->cands[i].host, hlen); pos += hlen;
    }
    *out_body_len = pos;
    return 0;
}

static int decode_body(const uint8_t *wire, size_t body_len, const uint8_t magic[4],
                       uint64_t now_ms, const char *expected_service,
                       const char *expected_client_pub, vlink_handoff_token *out_token) {
    if (body_len < 151u || memcmp(wire, magic, 4) != 0) return -1;
    vlink_handoff_token tok;
    memset(&tok, 0, sizeof tok);
    size_t pos = 4;
    tok.issued_ms = get_be64(wire + pos); pos += 8;
    tok.expires_ms = get_be64(wire + pos); pos += 8;
    memcpy(tok.target_pub, wire + pos, 64); tok.target_pub[64] = '\0'; pos += 64;
    memcpy(tok.client_pub, wire + pos, 64); tok.client_pub[64] = '\0'; pos += 64;
    uint8_t slen = wire[pos++];
    uint8_t rlen = wire[pos++];
    tok.cand_count = wire[pos++];

    if (slen == 0 || slen >= sizeof tok.service ||
        rlen == 0 || rlen >= sizeof tok.role ||
        tok.cand_count == 0 || tok.cand_count > VLINK_HANDOFF_MAX_CANDS ||
        !is_hex64(tok.target_pub) || !is_hex64(tok.client_pub) ||
        pos + slen + rlen > body_len ||
        !is_valid_token_bytes(wire + pos, slen) ||
        !is_valid_role_bytes(wire + pos + slen, rlen)) {
        crypto_wipe(&tok, sizeof tok);
        return -1;
    }
    memcpy(tok.service, wire + pos, slen); tok.service[slen] = '\0'; pos += slen;
    memcpy(tok.role, wire + pos, rlen); tok.role[rlen] = '\0'; pos += rlen;

    for (uint8_t i = 0; i < tok.cand_count; ++i) {
        if (pos + 4u > body_len) { crypto_wipe(&tok, sizeof tok); return -1; }
        tok.cands[i].tier = wire[pos++];
        tok.cands[i].port = get_be16(wire + pos); pos += 2;
        uint8_t hlen = wire[pos++];
        if (tok.cands[i].tier > 3u || hlen == 0 || hlen >= sizeof tok.cands[i].host ||
            tok.cands[i].port == 0 || pos + hlen > body_len ||
            !is_valid_token_bytes(wire + pos, hlen)) {
            crypto_wipe(&tok, sizeof tok);
            return -1;
        }
        memcpy(tok.cands[i].host, wire + pos, hlen);
        tok.cands[i].host[hlen] = '\0';
        pos += hlen;
    }
    /* Allow bounded +-5s distributed wall-clock skew on issued_ms; overflow-safe subtraction */
    if (pos != body_len || tok.expires_ms <= tok.issued_ms ||
        (tok.expires_ms - tok.issued_ms) > 3600000ULL ||
        (tok.issued_ms > now_ms && (tok.issued_ms - now_ms) > 5000ULL) ||
        now_ms >= tok.expires_ms ||
        (expected_service && strcmp(tok.service, expected_service) != 0) ||
        (expected_client_pub && strcmp(tok.client_pub, expected_client_pub) != 0)) {
        crypto_wipe(&tok, sizeof tok);
        return -1;
    }
    *out_token = tok;
    return 0;
}

static void compute_mac(const uint8_t key[32], const uint8_t *body, size_t body_len,
                        uint8_t mac_out[VLINK_HANDOFF_MAC_LEN]) {
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, VLINK_HANDOFF_MAC_LEN, key, 32);
    crypto_blake2b_update(&ctx, k_handoff_v1_domain, sizeof(k_handoff_v1_domain) - 1u);
    crypto_blake2b_update(&ctx, body, body_len);
    crypto_blake2b_final(&ctx, mac_out);
}

int vlink_handoff_issue(const vlink_handoff_token *token, const uint8_t gateway_key[32],
                        uint8_t *out_wire, size_t out_cap, size_t *out_len) {
    if (!gateway_key || !is_nonzero_bytes(gateway_key, 32) || !out_len) return -1;
    size_t body_len = 0;
    if (encode_body(token, k_handoff_v1_magic, VLINK_HANDOFF_MAC_LEN, out_wire, out_cap, &body_len) != 0)
        return -1;
    compute_mac(gateway_key, out_wire, body_len, out_wire + body_len);
    *out_len = body_len + VLINK_HANDOFF_MAC_LEN;
    return 0;
}

int vlink_handoff_verify(const uint8_t *wire, size_t wire_len, const uint8_t gateway_key[32],
                         uint64_t now_ms, const char *expected_service,
                         const char *expected_client_pub, vlink_handoff_token *out_token) {
    if (!wire || !gateway_key || !is_nonzero_bytes(gateway_key, 32) || !out_token) return -1;
    if (wire_len < 151u + VLINK_HANDOFF_MAC_LEN || wire_len > VLINK_HANDOFF_MAX_WIRE) return -1;
    size_t body_len = wire_len - VLINK_HANDOFF_MAC_LEN;

    uint8_t expect_mac[VLINK_HANDOFF_MAC_LEN];
    compute_mac(gateway_key, wire, body_len, expect_mac);
    int bad_mac = crypto_verify32(expect_mac, wire + body_len);
    crypto_wipe(expect_mac, sizeof expect_mac);
    if (bad_mac != 0) return -1;

    return decode_body(wire, body_len, k_handoff_v1_magic, now_ms,
                       expected_service, expected_client_pub, out_token);
}

/* ---- VLH2: EdDSA Asymmetric Offline Signing (Monocypher EdDSA-BLAKE2b) ---- */

int vlink_handoff_keygen_eddsa(const uint8_t seed[32], uint8_t secret_key[64], uint8_t public_key[32]) {
    if (!seed || !secret_key || !public_key || !is_nonzero_bytes(seed, 32)) return -1;
    uint8_t tmp_seed[32];
    memcpy(tmp_seed, seed, 32);
    crypto_eddsa_key_pair(secret_key, public_key, tmp_seed);
    crypto_wipe(tmp_seed, sizeof tmp_seed);
    return 0;
}

static void compute_eddsa_digest(const uint8_t *body, size_t body_len, uint8_t digest[64]) {
    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, 64);
    crypto_blake2b_update(&ctx, k_handoff_v2_domain, sizeof(k_handoff_v2_domain) - 1u);
    crypto_blake2b_update(&ctx, body, body_len);
    crypto_blake2b_final(&ctx, digest);
}

int vlink_handoff_issue_eddsa(const vlink_handoff_token *token, const uint8_t secret_key[64],
                              uint8_t *out_wire, size_t out_cap, size_t *out_len) {
    if (!secret_key || !is_nonzero_bytes(secret_key, 32) ||
        !is_nonzero_bytes(secret_key + 32, 32) || !out_len) return -1;
    /* Verify secret_key[32..63] matches public key derived from secret_key[0..31] to prevent
     * mismatched-pubkey EdDSA nonce-collision scalar leak! */
    uint8_t seed_copy[32], check_sk[64], check_pk[32];
    memcpy(seed_copy, secret_key, 32);
    crypto_eddsa_key_pair(check_sk, check_pk, seed_copy);
    int pk_bad = crypto_verify32(check_pk, secret_key + 32);
    crypto_wipe(seed_copy, sizeof seed_copy);
    crypto_wipe(check_sk, sizeof check_sk);
    crypto_wipe(check_pk, sizeof check_pk);
    if (pk_bad != 0) return -1;

    size_t body_len = 0;
    if (encode_body(token, k_handoff_v2_magic, VLINK_HANDOFF_SIG_LEN, out_wire, out_cap, &body_len) != 0)
        return -1;
    uint8_t digest[64];
    compute_eddsa_digest(out_wire, body_len, digest);
    crypto_eddsa_sign(out_wire + body_len, secret_key, digest, sizeof digest);
    crypto_wipe(digest, sizeof digest);
    *out_len = body_len + VLINK_HANDOFF_SIG_LEN;
    return 0;
}

int vlink_handoff_verify_eddsa(const uint8_t *wire, size_t wire_len, const uint8_t public_key[32],
                               uint64_t now_ms, const char *expected_service,
                               const char *expected_client_pub, vlink_handoff_token *out_token) {
    if (!wire || !public_key || !is_nonzero_bytes(public_key, 32) || !out_token) return -1;
    if (wire_len < 151u + VLINK_HANDOFF_SIG_LEN || wire_len > VLINK_HANDOFF_MAX_WIRE) return -1;
    if (memcmp(wire, k_handoff_v2_magic, 4) != 0) return -1;
    size_t body_len = wire_len - VLINK_HANDOFF_SIG_LEN;

    uint8_t digest[64];
    compute_eddsa_digest(wire, body_len, digest);
    int bad_sig = crypto_eddsa_check(wire + body_len, public_key, digest, sizeof digest);
    crypto_wipe(digest, sizeof digest);
    if (bad_sig != 0) return -1;

    return decode_body(wire, body_len, k_handoff_v2_magic, now_ms,
                       expected_service, expected_client_pub, out_token);
}
