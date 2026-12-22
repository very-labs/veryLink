#ifndef VLINK_SERVICE_H
#define VLINK_SERVICE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Value types, not wire layouts. A name alone is NOT an identity. Use a
 * locally trusted publisher key, never a key supplied by relay discovery. */
typedef struct vlink_service_id {
    char name[96];       /* namespace/device/service */
    char publisher[65];  /* lowercase hex device public key */
} vlink_service_id;

int vlink_service_name_valid(const char *name);
int vlink_service_key_valid(const char *key);
/* Boolean results. Invalid input leaves out unchanged. */
int vlink_service_id_init(vlink_service_id *out, const char *name, const char *publisher);
int vlink_service_id_equal(const vlink_service_id *a, const vlink_service_id *b);

/* Single owner, zero-initialize. Scope one slot to one authenticated session.
 * Authority supplies a fresh nonzero token and strictly increasing generation.
 * Time is monotonic ms. Deadlines are exclusive. No persistence or I/O. */
typedef struct vlink_service_lease {
    vlink_service_id service;
    uint64_t token, generation, expires_ms;
} vlink_service_lease;

int vlink_service_grant(vlink_service_lease *slot, const vlink_service_id *service,
                        uint64_t token, uint64_t generation, uint64_t now_ms, uint32_t ttl_s);
int vlink_service_live(const vlink_service_lease *slot, uint64_t now_ms);
int vlink_service_renew(vlink_service_lease *slot, uint64_t token, uint64_t generation,
                        uint64_t now_ms, uint32_t ttl_s);
int vlink_service_release(vlink_service_lease *slot, uint64_t token, uint64_t generation);

#ifdef __cplusplus
}
#endif
#endif
