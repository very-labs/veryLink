#ifndef VLINK_EXT_H
#define VLINK_EXT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Pluggable upper-layer protocol extension registry on top of veryLink Lane C & VLCAPS.
 * System-reserved message types (0x31 PROBE/VLCAPS/VLDRAIN, 0x32 CAPS, 0x50..0x56 CHAN_*)
 * are strictly forbidden from being claimed by upper-layer extensions. */

#define VLINK_EXT_MAX_PLUGINS 16u
#define VLINK_EXT_MAX_NAME    32u

typedef int (*vlink_ext_handler_fn)(void *ctx, uint8_t msg_type,
                                    const uint8_t *payload, size_t len);

typedef struct vlink_ext_entry {
    int used;
    char name[VLINK_EXT_MAX_NAME];
    uint32_t cap_bit;     /* Single bit (1u << k) advertised in upper-layer ext mask */
    uint8_t min_type;     /* Inclusive Lane C message type range */
    uint8_t max_type;     /* Inclusive Lane C message type range */
    vlink_ext_handler_fn handler;
    void *ctx;
} vlink_ext_entry;

typedef struct vlink_ext_registry {
    vlink_ext_entry entries[VLINK_EXT_MAX_PLUGINS];
    uint32_t local_mask;
} vlink_ext_registry;

void vlink_ext_registry_init(vlink_ext_registry *reg);

/* Returns 1 if `msg_type` is reserved by the veryLink core transport layer. */
int vlink_ext_is_reserved_type(uint8_t msg_type);

/* Register a sub-protocol handler for [min_type..max_type] and `cap_bit`.
 * Returns 0 on success, -1 on invalid args, reserved type collision, cap collision, or overlap. */
int vlink_ext_register(vlink_ext_registry *reg, const char *name, uint32_t cap_bit,
                       uint8_t min_type, uint8_t max_type,
                       vlink_ext_handler_fn handler, void *ctx);

/* Unregister by name; returns 0 on success, -1 if not found. */
int vlink_ext_unregister(vlink_ext_registry *reg, const char *name);

/* Intersect local & peer extension bitmasks. */
uint32_t vlink_ext_negotiate(const vlink_ext_registry *reg, uint32_t peer_ext_mask);

/* Dispatch an incoming Lane C application frame to the registered handler (gated by active_mask).
 * Returns handler return value (>= 0) on dispatch, -1 if no handler matches or capability inactive. */
int vlink_ext_dispatch(const vlink_ext_registry *reg, uint32_t active_mask,
                       uint8_t msg_type, const uint8_t *payload, size_t len);

/* Minimal binary TLV codec for extensible sub-protocol negotiation payloads:
 *   [uint16_t tag_be][uint16_t len_be][bytes...] */
int vlink_ext_tlv_write(uint8_t *buf, size_t cap, size_t *offset,
                        uint16_t tag, const void *val, uint16_t len);
int vlink_ext_tlv_read(const uint8_t *buf, size_t len, size_t *offset,
                       uint16_t *out_tag, const uint8_t **out_val, uint16_t *out_len);

#ifdef __cplusplus
}
#endif
#endif
