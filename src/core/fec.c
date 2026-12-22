#include "core/fec.h"

#include <string.h>

void vlink_fec_parity(const uint8_t *const *parts, const size_t *lens, int count, uint8_t *parity,
                      size_t parity_len) {
    int i;
    size_t j;

    memset(parity, 0, parity_len);
    for (i = 0; i < count; i++) {
        if (!parts[i]) continue;
        for (j = 0; j < lens[i] && j < parity_len; j++) parity[j] ^= parts[i][j];
    }
}

int vlink_fec_recover(const uint8_t *const *parts, const size_t *lens, int count,
                      const uint8_t *parity, size_t parity_len, int missing, uint8_t *out) {
    int i;
    size_t j;

    if (missing < 0 || missing >= count) return -1;
    memset(out, 0, parity_len);
    memcpy(out, parity, parity_len);
    for (i = 0; i < count; i++) {
        if (i == missing || !parts[i]) continue;
        for (j = 0; j < lens[i] && j < parity_len; j++) out[j] ^= parts[i][j];
    }
    return 0;
}
