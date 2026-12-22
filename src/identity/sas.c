#include "identity/sas.h"

#include <stdio.h>
#include <string.h>

#include "monocypher.h"

static void hash2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[64]) {
    uint8_t buf[128];
    if (alen + blen > sizeof buf) return;
    memcpy(buf, a, alen);
    memcpy(buf + alen, b, blen);
    crypto_blake2b(out, 64, buf, alen + blen);
    crypto_wipe(buf, sizeof buf);
}

void vlink_sas_commit(const uint8_t h[64], const uint8_t nr[32], uint8_t out[64]) {
    hash2(h, 64, nr, 32, out);
}

int vlink_sas_verify(const uint8_t h[64], const uint8_t nr[32], const uint8_t commit[64]) {
    uint8_t check[64];
    int ok;
    vlink_sas_commit(h, nr, check);
    ok = crypto_verify64(check, commit) == 0;
    crypto_wipe(check, sizeof check);
    return ok;
}

void vlink_sas_code(const uint8_t h[64], const uint8_t ni[32], const uint8_t nr[32], char out[7]) {
    uint8_t buf[128];
    uint8_t digest[64];
    uint64_t v = 0;
    int i;

    memcpy(buf, h, 64);
    memcpy(buf + 64, ni, 32);
    memcpy(buf + 96, nr, 32);
    crypto_blake2b(digest, 64, buf, sizeof buf);
    for (i = 0; i < 8; i++) v = (v << 8) | digest[i];
    v %= 1000000u;
    snprintf(out, 7, "%06llu", (unsigned long long)v);
    crypto_wipe(buf, sizeof buf);
    crypto_wipe(digest, sizeof digest);
}
