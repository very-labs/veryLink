#include "vlink_ext.h"
#include <string.h>

void vlink_ext_registry_init(vlink_ext_registry *reg) {
    if (!reg) return;
    memset(reg, 0, sizeof *reg);
}

int vlink_ext_is_reserved_type(uint8_t msg_type) {
    if (msg_type == 0x31u || msg_type == 0x32u) return 1; /* PROBE/VLCAPS/VLDRAIN, CAPS */
    if (msg_type == 0x42u || msg_type == 0x43u) return 1; /* COORD_OFFER, RELAY_PACKET */
    if (msg_type >= 0x50u && msg_type <= 0x56u) return 1; /* CHAN_OPEN..CHAN_ABORT */
    return 0;
}

static int valid_ext_name(const char *s) {
    if (!s || !*s) return 0;
    size_t len = 0;
    for (; s[len]; ++len) {
        unsigned char c = (unsigned char)s[len];
        if (len >= VLINK_EXT_MAX_NAME - 1u) return 0;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return len > 0;
}

int vlink_ext_register(vlink_ext_registry *reg, const char *name, uint32_t cap_bit,
                       uint8_t min_type, uint8_t max_type,
                       vlink_ext_handler_fn handler, void *ctx) {
    if (!reg || !valid_ext_name(name) || !handler || min_type > max_type) return -1;
    /* cap_bit must be either 0 (always-on) or a single power-of-two bit */
    if (cap_bit != 0u && (cap_bit & (cap_bit - 1u)) != 0u) return -1;
    for (unsigned t = min_type; t <= max_type; ++t) {
        if (vlink_ext_is_reserved_type((uint8_t)t)) return -1;
    }

    char name_copy[VLINK_EXT_MAX_NAME];
    size_t nlen = strlen(name);
    memcpy(name_copy, name, nlen + 1u);

    int free_slot = -1;
    for (unsigned i = 0; i < VLINK_EXT_MAX_PLUGINS; ++i) {
        const vlink_ext_entry *e = &reg->entries[i];
        if (!e->used) {
            if (free_slot < 0) free_slot = (int)i;
            continue;
        }
        if (strncmp(e->name, name_copy, VLINK_EXT_MAX_NAME) == 0) return -1;
        if (cap_bit != 0u && e->cap_bit == cap_bit) return -1;
        if (!(max_type < e->min_type || min_type > e->max_type)) return -1; /* Range overlap */
    }
    if (free_slot < 0) return -1;

    vlink_ext_entry *dst = &reg->entries[free_slot];
    memset(dst, 0, sizeof *dst);
    dst->used = 1;
    memcpy(dst->name, name_copy, nlen + 1u);
    dst->cap_bit = cap_bit;
    dst->min_type = min_type;
    dst->max_type = max_type;
    dst->handler = handler;
    dst->ctx = ctx;
    reg->local_mask |= cap_bit;
    return 0;
}

int vlink_ext_unregister(vlink_ext_registry *reg, const char *name) {
    if (!reg || !name) return -1;
    char name_copy[VLINK_EXT_MAX_NAME];
    size_t nlen = 0;
    while (nlen < VLINK_EXT_MAX_NAME - 1u && name[nlen]) {
        name_copy[nlen] = name[nlen];
        nlen++;
    }
    if (nlen == 0 || name[nlen] != '\0') return -1;
    name_copy[nlen] = '\0';
    for (unsigned i = 0; i < VLINK_EXT_MAX_PLUGINS; ++i) {
        if (reg->entries[i].used && strncmp(reg->entries[i].name, name_copy, VLINK_EXT_MAX_NAME) == 0) {
            reg->local_mask &= ~reg->entries[i].cap_bit;
            memset(&reg->entries[i], 0, sizeof reg->entries[i]);
            return 0;
        }
    }
    return -1;
}

uint32_t vlink_ext_negotiate(const vlink_ext_registry *reg, uint32_t peer_ext_mask) {
    return reg ? (reg->local_mask & peer_ext_mask) : 0u;
}

int vlink_ext_dispatch(const vlink_ext_registry *reg, uint32_t active_mask,
                       uint8_t msg_type, const uint8_t *payload, size_t len) {
    if (!reg || (len > 0 && !payload) || vlink_ext_is_reserved_type(msg_type)) return -1;
    for (unsigned i = 0; i < VLINK_EXT_MAX_PLUGINS; ++i) {
        const vlink_ext_entry *e = &reg->entries[i];
        if (!e->used) continue;
        if (msg_type < e->min_type || msg_type > e->max_type) continue;
        if (e->cap_bit != 0u && (active_mask & e->cap_bit) == 0u) return -1;
        return e->handler(e->ctx, msg_type, payload, len);
    }
    return -1;
}

int vlink_ext_tlv_write(uint8_t *buf, size_t cap, size_t *offset,
                        uint16_t tag, const void *val, uint16_t len) {
    if (!buf || !offset || (len > 0 && !val)) return -1;
    if (*offset > cap || cap - *offset < (size_t)4u + len) return -1;
    size_t pos = *offset;
    buf[pos]     = (uint8_t)(tag >> 8);
    buf[pos + 1] = (uint8_t)(tag & 0xffu);
    buf[pos + 2] = (uint8_t)(len >> 8);
    buf[pos + 3] = (uint8_t)(len & 0xffu);
    if (len > 0) memmove(buf + pos + 4, val, len);
    *offset = pos + 4u + len;
    return 0;
}

int vlink_ext_tlv_read(const uint8_t *buf, size_t len, size_t *offset,
                       uint16_t *out_tag, const uint8_t **out_val, uint16_t *out_len) {
    if (!buf || !offset || !out_tag || !out_val || !out_len) return -1;
    if (*offset >= len || len - *offset < 4u) return -1;
    size_t pos = *offset;
    uint16_t tag = (uint16_t)(((uint16_t)buf[pos] << 8) | buf[pos + 1]);
    uint16_t vlen = (uint16_t)(((uint16_t)buf[pos + 2] << 8) | buf[pos + 3]);
    if (len - pos - 4u < vlen) return -1;
    *out_tag = tag;
    *out_val = buf + pos + 4u;
    *out_len = vlen;
    *offset = pos + 4u + vlen;
    return 0;
}
