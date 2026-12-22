#ifndef VLINK_UTIL_RNG_H
#define VLINK_UTIL_RNG_H

#include <stdint.h>

/* Deterministic xorshift64* generator for tests and simulations.
 * Production nodes inject the platform CSPRNG through vlink_config. */
typedef struct vlink_test_rng {
    uint64_t state;
} vlink_test_rng;

void vlink_test_rng_seed(vlink_test_rng *r, uint64_t seed);
uint64_t vlink_test_rng_next(vlink_test_rng *r);

#endif
