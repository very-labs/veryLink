#include "vlink_relay/mesh.h"

#include <string.h>

static const uint8_t kMagic[4] = {'V', 'L', 'M', 'H'};

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int valid_pattern(const char *pat) {
    if (!pat || !*pat) return 0;
    size_t len = strnlen(pat, VLINK_MESH_PAT_CAP);
    if (len == 0 || len >= VLINK_MESH_PAT_CAP) return 0;
    int stars = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)pat[i];
        if (c == '*') {
            stars++;
            if (stars > 1) return 0;
            /* Only allow trailing slash-star prefix wildcard (>=3 chars) or leading star-dot suffix wildcard (>=3 chars) */
            if (!((i == len - 1 && len >= 3 && pat[len - 2] == '/') ||
                  (i == 0 && len >= 3 && pat[1] == '.'))) {
                return 0;
            }
        } else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                     c == '-' || c == '.' || c == '/')) {
            return 0;
        }
    }
    return 1;
}

static int all_zero_32(const uint8_t id[32]) {
    for (int i = 0; i < 32; ++i)
        if (id[i] != 0) return 0;
    return 1;
}

void vlink_mesh_init(vlink_mesh_table *t, const uint8_t self_id[32]) {
    if (!t) return;
    memset(t, 0, sizeof *t);
    if (self_id) memcpy(t->self_id, self_id, 32);
}

int vlink_mesh_advertise(vlink_mesh_table *t, const char *pattern, int32_t next_hop_id,
                         const uint8_t origin_id[32], uint8_t hops, uint32_t metric,
                         uint64_t now_ms, uint32_t ttl_ms) {
    if (!t || !valid_pattern(pattern) || next_hop_id < 0 || !origin_id || all_zero_32(origin_id))
        return -1;
    if (hops >= VLINK_MESH_MAX_HOPS || ttl_ms == 0) return -1;
    /* Loop guard: reject remote mesh re-advertisement of our own origin_id */
    if (hops > 0 && !all_zero_32(t->self_id) && memcmp(origin_id, t->self_id, 32) == 0)
        return -1;

    uint64_t exp = (now_ms <= UINT64_MAX - ttl_ms) ? (now_ms + ttl_ms) : UINT64_MAX;
    int free_idx = -1;
    for (int i = 0; i < VLINK_MESH_MAX_ROUTES; ++i) {
        vlink_mesh_route *r = &t->routes[i];
        if (r->used && now_ms >= r->expires_ms) {
            r->used = 0; /* Reclaim expired slot immediately */
        }
        if (!r->used) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        /* Reject reflected remote route if we already hold a strictly shorter hop for same (pattern, origin_id) */
        if (hops > 0 && strcmp(r->pattern, pattern) == 0 &&
            memcmp(r->origin_id, origin_id, 32) == 0 && r->hops < hops &&
            r->next_hop_id != next_hop_id) {
            return -1;
        }
        if (r->next_hop_id == next_hop_id && strcmp(r->pattern, pattern) == 0) {
            memcpy(r->origin_id, origin_id, 32);
            r->hops = hops;
            r->metric = metric;
            r->expires_ms = exp;
            return 0;
        }
    }
    if (free_idx < 0) return -1;
    vlink_mesh_route *slot = &t->routes[free_idx];
    memset(slot, 0, sizeof *slot);
    slot->used = 1;
    size_t plen = strlen(pattern);
    memcpy(slot->pattern, pattern, plen + 1);
    slot->next_hop_id = next_hop_id;
    memcpy(slot->origin_id, origin_id, 32);
    slot->hops = hops;
    slot->metric = metric;
    slot->expires_ms = exp;
    return 0;
}

void vlink_mesh_withdraw(vlink_mesh_table *t, const char *pattern, int32_t next_hop_id) {
    if (!t || !pattern) return;
    for (int i = 0; i < VLINK_MESH_MAX_ROUTES; ++i) {
        if (t->routes[i].used && t->routes[i].next_hop_id == next_hop_id &&
            strcmp(t->routes[i].pattern, pattern) == 0) {
            t->routes[i].used = 0;
        }
    }
}

int vlink_mesh_withdraw_hop(vlink_mesh_table *t, int32_t next_hop_id) {
    if (!t) return 0;
    int removed = 0;
    for (int i = 0; i < VLINK_MESH_MAX_ROUTES; ++i) {
        if (t->routes[i].used && t->routes[i].next_hop_id == next_hop_id) {
            t->routes[i].used = 0;
            removed++;
        }
    }
    return removed;
}

int vlink_mesh_prune(vlink_mesh_table *t, uint64_t now_ms) {
    if (!t) return 0;
    int pruned = 0;
    for (int i = 0; i < VLINK_MESH_MAX_ROUTES; ++i) {
        if (t->routes[i].used && now_ms >= t->routes[i].expires_ms) {
            t->routes[i].used = 0;
            pruned++;
        }
    }
    return pruned;
}

/* Match quality: 0 = no match, 1000 = exact match, 1..999 = wildcard specificity (fixed chars). */
static int match_score(const char *pat, const char *target) {
    size_t plen = strlen(pat);
    size_t tlen = strlen(target);
    if (strcmp(pat, target) == 0) return 1000;
    if (plen >= 2 && pat[plen - 1] == '*' && pat[plen - 2] == '/') {
        size_t prefix_len = plen - 1; /* includes '/' */
        if (tlen > prefix_len && memcmp(target, pat, prefix_len) == 0)
            return (int)prefix_len;
    }
    if (plen >= 2 && pat[0] == '*' && pat[1] == '.') {
        size_t suffix_len = plen - 1; /* includes '.' */
        if (tlen > suffix_len && memcmp(target + tlen - suffix_len, pat + 1, suffix_len) == 0)
            return (int)suffix_len;
    }
    return 0;
}

int vlink_mesh_lookup(const vlink_mesh_table *t, const char *target,
                      uint64_t now_ms, vlink_mesh_route *out) {
    if (!t || !target || !*target || strchr(target, '*') != NULL) return -1;
    int best_idx = -1;
    int best_spec = 0;
    for (int i = 0; i < VLINK_MESH_MAX_ROUTES; ++i) {
        const vlink_mesh_route *r = &t->routes[i];
        if (!r->used || now_ms >= r->expires_ms) continue;
        int spec = match_score(r->pattern, target);
        if (spec == 0) continue;
        if (best_idx < 0 || spec > best_spec ||
            (spec == best_spec && r->metric < t->routes[best_idx].metric)) {
            best_idx = i;
            best_spec = spec;
        }
    }
    if (best_idx < 0) return -1;
    if (out) *out = t->routes[best_idx];
    return 0;
}

int vlink_mesh_is_packet(const uint8_t *buf, size_t len) {
    return (buf && len >= 48 && memcmp(buf, kMagic, 4) == 0 && buf[4] == VLINK_MESH_VER) ? 1 : 0;
}

size_t vlink_mesh_build(uint8_t *buf, size_t cap, const vlink_mesh_wire_msg *msg) {
    if (!buf || !msg || !valid_pattern(msg->pattern) || all_zero_32(msg->origin_id)) return 0;
    if (msg->type != VLINK_MESH_ADV && msg->type != VLINK_MESH_WITHDRAW) return 0;
    if (msg->hops >= VLINK_MESH_MAX_HOPS) return 0;
    size_t plen = strlen(msg->pattern);
    size_t total = 48u + plen;
    if (cap < total) return 0;

    memcpy(buf, kMagic, 4);
    buf[4] = VLINK_MESH_VER;
    buf[5] = msg->type;
    buf[6] = msg->hops;
    buf[7] = (uint8_t)plen;
    put32(buf + 8, msg->metric);
    put32(buf + 12, msg->ttl_ms);
    memcpy(buf + 16, msg->origin_id, 32);
    memcpy(buf + 48, msg->pattern, plen);
    return total;
}

int vlink_mesh_parse(const uint8_t *buf, size_t len, vlink_mesh_wire_msg *out) {
    if (!vlink_mesh_is_packet(buf, len)) return -1;
    uint8_t type = buf[5];
    uint8_t hops = buf[6];
    uint8_t plen = buf[7];
    if ((type != VLINK_MESH_ADV && type != VLINK_MESH_WITHDRAW) ||
        hops >= VLINK_MESH_MAX_HOPS || plen == 0 || plen >= VLINK_MESH_PAT_CAP ||
        len != (size_t)(48u + plen)) {
        return -1;
    }
    vlink_mesh_wire_msg m;
    memset(&m, 0, sizeof m);
    m.type = type;
    m.hops = hops;
    m.metric = get32(buf + 8);
    m.ttl_ms = get32(buf + 12);
    if (type == VLINK_MESH_ADV && m.ttl_ms == 0) return -1;
    memcpy(m.origin_id, buf + 16, 32);
    memcpy(m.pattern, buf + 48, plen);
    m.pattern[plen] = '\0';
    if (memchr(m.pattern, '\0', plen) != NULL) return -1;
    if (all_zero_32(m.origin_id) || !valid_pattern(m.pattern)) return -1;
    if (out) *out = m;
    return 0;
}
