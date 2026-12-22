#include "util/rng.h"

void vlink_test_rng_seed(vlink_test_rng *r, uint64_t seed) {
    /* Zero is a fixed point of xorshift; fold it to a non-zero constant. */
    r->state = seed ? seed : UINT64_C(0x9e3779b97f4a7c15);
}

uint64_t vlink_test_rng_next(vlink_test_rng *r) {
    uint64_t x = r->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->state = x;
    return x * UINT64_C(2685821657736338717);
}
