#ifndef VLINK_RELAY_MESH_H
#define VLINK_RELAY_MESH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * P5 micro-module: `vlink_relay_mesh`
 * Zero-trust leased route table & wire codec for multi-vlinkd + multi-relay mesh routing
 * (docs/26-relay-capability-design.md).
 *
 * - Supports exact names ("gateway.internal", "home/media/stream"), prefix wildcards ("home/ + *"),
 *   and suffix wildcards ("*.edge.vlink", "*.vlink").
 * - Deterministic lookup: Exact > Longest wildcard > Lowest metric (local vlinkd beats mesh hop).
 * - Built-in hop cap (max 4) & origin_id loop prevention.
 * - SECURITY: VLMH frames MUST travel inside an authenticated Noise control channel.
 */
#define VLINK_MESH_VER         1
#define VLINK_MESH_MAX_ROUTES  64
#define VLINK_MESH_MAX_HOPS    4
#define VLINK_MESH_PAT_CAP     64

typedef enum {
    VLINK_MESH_ADV      = 1,
    VLINK_MESH_WITHDRAW = 2
} vlink_mesh_msg_type;

typedef struct vlink_mesh_route {
    int used;
    char pattern[VLINK_MESH_PAT_CAP];
    int32_t next_hop_id;     /* local vlinkd session id or peer relay link id */
    uint8_t origin_id[32];   /* originating node/relay public key (loop guard) */
    uint8_t hops;            /* 0 = local vlinkd, 1..3 = via peer relay */
    uint32_t metric;         /* lower is better (e.g. hops*1000 + rtt_ms) */
    uint64_t expires_ms;     /* monotonic expiry timestamp */
} vlink_mesh_route;

typedef struct vlink_mesh_table {
    vlink_mesh_route routes[VLINK_MESH_MAX_ROUTES];
    uint8_t self_id[32];     /* this relay's own 32-byte public key */
} vlink_mesh_table;

typedef struct vlink_mesh_wire_msg {
    uint8_t type;            /* vlink_mesh_msg_type */
    uint8_t hops;
    uint32_t metric;
    uint32_t ttl_ms;
    uint8_t origin_id[32];
    char pattern[VLINK_MESH_PAT_CAP];
} vlink_mesh_wire_msg;

void vlink_mesh_init(vlink_mesh_table *t, const uint8_t self_id[32]);

/* Advertise or renew a route lease. Rejects self-originated loops and hops >= VLINK_MESH_MAX_HOPS.
 * Returns 0 on success, -1 on reject/full. */
int vlink_mesh_advertise(vlink_mesh_table *t, const char *pattern, int32_t next_hop_id,
                         const uint8_t origin_id[32], uint8_t hops, uint32_t metric,
                         uint64_t now_ms, uint32_t ttl_ms);

/* Withdraw a single (pattern, next_hop_id) route, or all routes via a disconnected next_hop_id. */
void vlink_mesh_withdraw(vlink_mesh_table *t, const char *pattern, int32_t next_hop_id);
int  vlink_mesh_withdraw_hop(vlink_mesh_table *t, int32_t next_hop_id);

/* Remove all expired leases at `now_ms`. Returns count pruned. */
int  vlink_mesh_prune(vlink_mesh_table *t, uint64_t now_ms);

/* Lookup best active route for `target` (Exact > Longest wildcard > Lowest metric).
 * Returns 0 on hit (fills *out if non-NULL), -1 if no route matches. */
int  vlink_mesh_lookup(const vlink_mesh_table *t, const char *target,
                       uint64_t now_ms, vlink_mesh_route *out);

/* Wire codec (Magic "VLMH" v1) for authenticated control-channel route propagation. */
int    vlink_mesh_is_packet(const uint8_t *buf, size_t len);
size_t vlink_mesh_build(uint8_t *buf, size_t cap, const vlink_mesh_wire_msg *msg);
int    vlink_mesh_parse(const uint8_t *buf, size_t len, vlink_mesh_wire_msg *out);

#ifdef __cplusplus
}
#endif

#endif
