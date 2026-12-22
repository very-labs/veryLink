#include <string.h>

#include "core/fec.h"
#include "test.h"

void test_fec(void);

static void test_recover_one(void) {
    uint8_t p0[32], p1[32], p2[32], p3[32];
    const uint8_t *parts[4];
    size_t lens[4] = {32, 32, 32, 32};
    uint8_t parity[32];
    uint8_t out[32];
    int i;

    for (i = 0; i < 32; i++) {
        p0[i] = (uint8_t)(i + 1);
        p1[i] = (uint8_t)(i * 3);
        p2[i] = (uint8_t)(i ^ 0x5a);
        p3[i] = (uint8_t)(255 - i);
    }
    parts[0] = p0;
    parts[1] = p1;
    parts[2] = p2;
    parts[3] = p3;
    vlink_fec_parity(parts, lens, 4, parity, 32);

    /* Lose index 2 and recover it exactly. */
    parts[2] = NULL;
    lens[2] = 0;
    CHECK(vlink_fec_recover(parts, lens, 4, parity, 32, 2, out) == 0);
    CHECK(memcmp(out, p2, 32) == 0);

    /* Unequal lengths: the short part is zero-padded. */
    {
        uint8_t a[4] = {1, 2, 3, 4};
        uint8_t b[2] = {9, 9};
        const uint8_t *ps[2] = {a, b};
        size_t ls[2] = {4, 2};
        uint8_t par[4];
        uint8_t rec[4];
        vlink_fec_parity(ps, ls, 2, par, 4);
        CHECK(par[0] == (1 ^ 9));
        CHECK(par[2] == 3);
        ps[0] = NULL;
        ls[0] = 0;
        CHECK(vlink_fec_recover(ps, ls, 2, par, 4, 0, rec) == 0);
        CHECK(memcmp(rec, a, 4) == 0);
    }
}

void test_fec(void) { test_recover_one(); }
