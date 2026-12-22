#include "vlink_mesh_ctrl.h"
#include "monocypher.h"
#include <ctype.h>
#include <string.h>

static const uint8_t k_vip_domain[]  = "vlink-mesh-vip-v1";
static const uint8_t k_ctrl_domain[] = "vlink-mesh-ctrl-v1";

static int is_nonzero_key32(const uint8_t k[32]) {
    if (!k) return 0;
    uint8_t acc = 0;
    for (size_t i = 0; i < 32u; ++i) acc |= k[i];
    return acc != 0;
}

static int valid_hex64(const char *s) {
    if (!s) return 0;
    for (size_t i = 0; i < 64u; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return s[64] == '\0';
}

static int valid_label(const char *s, size_t max_len) {
    if (!s || !*s) return 0;
    size_t n = 0;
    for (; s[n]; ++n) {
        unsigned char c = (unsigned char)s[n];
        if (n >= max_len - 1u) return 0;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return 0;
    }
    if (n == 0 || s[0] == '-' || s[n - 1u] == '-') return 0;
    if (strcmp(s, "localhost") == 0) return 0; /* Never allow hijacking localhost */
    return 1;
}

static int valid_role(const char *s) {
    if (!s) return 0;
    size_t n = strnlen(s, 16u);
    if (n == 0 || n >= 16u) return 0;
    return !strcmp(s, "guest") || !strcmp(s, "member") ||
           !strcmp(s, "operator") || !strcmp(s, "admin");
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

static void ctrl_mac(const uint8_t key[32], uint8_t msg_type, const uint8_t *body, size_t body_len,
                     uint8_t out_mac[VLINK_MESH_MAC_LEN]) {
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, VLINK_MESH_MAC_LEN, key, 32u);
    crypto_blake2b_update(&ctx, k_ctrl_domain, sizeof(k_ctrl_domain) - 1u);
    crypto_blake2b_update(&ctx, &msg_type, 1u);
    crypto_blake2b_update(&ctx, body, body_len);
    crypto_blake2b_final(&ctx, out_mac);
}

void vlink_mesh_roster_init(vlink_mesh_roster *r, const uint8_t ctrl_key[32],
                            vlink_mesh_sdp_cb on_sdp, void *sdp_ctx) {
    if (!r) return;
    memset(r, 0, sizeof *r);
    if (ctrl_key && is_nonzero_key32(ctrl_key)) {
        memcpy(r->ctrl_key, ctrl_key, 32u);
        r->has_ctrl_key = 1;
    }
    r->on_sdp = on_sdp;
    r->sdp_ctx = sdp_ctx;
}

int vlink_mesh_derive_vip(const char *pubkey, uint8_t out_vip[4]) {
    if (!valid_hex64(pubkey) || !out_vip) return -1;
    uint8_t msg[sizeof(k_vip_domain) - 1u + 64u];
    memcpy(msg, k_vip_domain, sizeof(k_vip_domain) - 1u);
    memcpy(msg + sizeof(k_vip_domain) - 1u, pubkey, 64u);
    uint8_t h[16];
    crypto_blake2b(h, sizeof h, msg, sizeof msg);
    uint8_t b1 = (uint8_t)(64u + (h[0] & 63u));
    uint8_t b2 = h[1];
    uint8_t b3 = h[2];
    if ((b2 == 0u && b3 == 0u) || (b2 == 255u && b3 == 255u)) b3 = 1u;
    out_vip[0] = 100u;
    out_vip[1] = b1;
    out_vip[2] = b2;
    out_vip[3] = b3;
    return 0;
}

int vlink_mesh_is_revoked(const vlink_mesh_roster *r, const char *pubkey) {
    if (!r || !valid_hex64(pubkey)) return 0;
    for (size_t i = 0; i < r->revoked_count; ++i) {
        if (strcmp(r->revoked_keys[i], pubkey) == 0) return 1;
    }
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
        if (r->nodes[i].used && r->nodes[i].revoked && strcmp(r->nodes[i].pubkey, pubkey) == 0)
            return 1;
    }
    return 0;
}

static int vip_in_use_by_other(const vlink_mesh_roster *r, const uint8_t vip[4], const char *pubkey) {
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
        const vlink_mesh_node *n = &r->nodes[i];
        if (!n->used || n->revoked) continue;
        if (memcmp(n->vip, vip, 4) == 0 && strcmp(n->pubkey, pubkey) != 0) return 1;
    }
    return 0;
}

int vlink_mesh_roster_upsert(vlink_mesh_roster *r, const char *pubkey, const char *hostname,
                             const char *site_id, const char *role, uint8_t is_exit_node,
                             uint64_t now_ms) {
    if (!r || !valid_hex64(pubkey) || !valid_label(hostname, 32u) ||
        !valid_label(site_id, 32u) || !valid_role(role)) return -1;
    if (vlink_mesh_is_revoked(r, pubkey)) return -1; /* Never admit or resurrect a revoked key! */

    int existing = -1, free_slot = -1;
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
        const vlink_mesh_node *n = &r->nodes[i];
        if (!n->used) {
            if (free_slot < 0) free_slot = (int)i;
            continue;
        }
        if (strcmp(n->pubkey, pubkey) == 0) {
            existing = (int)i;
        } else if (!n->revoked && strcmp(n->hostname, hostname) == 0) {
            return -1;
        }
    }
    int idx = (existing >= 0) ? existing : free_slot;
    if (idx < 0) return -1;

    uint8_t vip[4];
    if (vlink_mesh_derive_vip(pubkey, vip) != 0) return -1;
    if (vip_in_use_by_other(r, vip, pubkey)) return -1; /* Reject order-dependent VIP split-brain */

    vlink_mesh_node *dst = &r->nodes[idx];
    uint64_t prev_seen = (existing >= 0) ? dst->last_seen_ms : 0;
    dst->used = 1;
    dst->revoked = 0;
    memcpy(dst->pubkey, pubkey, 65u);
    strcpy(dst->hostname, hostname);
    strcpy(dst->site_id, site_id);
    strcpy(dst->role, role);
    memcpy(dst->vip, vip, 4u);
    dst->is_exit_node = is_exit_node ? 1u : 0u;
    dst->last_seen_ms = now_ms ? now_ms : prev_seen;
    return 0;
}

int vlink_mesh_roster_revoke(vlink_mesh_roster *r, const char *pubkey, uint64_t new_gen) {
    if (!r || !valid_hex64(pubkey)) return -1;
    /* Strictly monotonic generation check BEFORE mutating state (rejects replay/downgrade & wrap) */
    if (new_gen <= r->revocation_gen || new_gen == UINT64_MAX) return -1;

    int already_in_rev = 0;
    for (size_t i = 0; i < r->revoked_count; ++i) {
        if (strcmp(r->revoked_keys[i], pubkey) == 0) { already_in_rev = 1; break; }
    }
    if (!already_in_rev) {
        if (r->revoked_count >= VLINK_MESH_MAX_REVOKED) return -1;
        memcpy(r->revoked_keys[r->revoked_count++], pubkey, 65u);
    }
    r->revocation_gen = new_gen;
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
        vlink_mesh_node *n = &r->nodes[i];
        if (n->used && strcmp(n->pubkey, pubkey) == 0) {
            memset(n, 0, sizeof *n); /* Free active node slot immediately; revocation table holds ban */
            break;
        }
    }
    return 0;
}

const vlink_mesh_node *vlink_mesh_lookup_host(const vlink_mesh_roster *r, const char *name) {
    if (!r || !name || !*name) return NULL;
    char norm[48];
    size_t len = 0;
    while (name[len] && len < sizeof(norm) - 1u) {
        norm[len] = (char)tolower((unsigned char)name[len]);
        len++;
    }
    if (name[len] != '\0') return NULL;
    norm[len] = '\0';
    if (len > 0 && norm[len - 1u] == '.') norm[--len] = '\0';
    if (len > 6u && strcmp(norm + len - 6u, ".vlink") == 0) {
        len -= 6u;
        norm[len] = '\0';
    }
    if (!valid_label(norm, 32u)) return NULL;
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
        const vlink_mesh_node *n = &r->nodes[i];
        if (n->used && !n->revoked && strcmp(n->hostname, norm) == 0) return n;
    }
    return NULL;
}

const vlink_mesh_node *vlink_mesh_lookup_vip(const vlink_mesh_roster *r, const uint8_t vip[4]) {
    if (!r || !vip) return NULL;
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
        const vlink_mesh_node *n = &r->nodes[i];
        if (n->used && !n->revoked && memcmp(n->vip, vip, 4) == 0) return n;
    }
    return NULL;
}

const vlink_mesh_node *vlink_mesh_lookup_key(const vlink_mesh_roster *r, const char *pubkey) {
    if (!r || !valid_hex64(pubkey)) return NULL;
    for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
        const vlink_mesh_node *n = &r->nodes[i];
        if (n->used && strcmp(n->pubkey, pubkey) == 0) return n;
    }
    return NULL;
}

/* 0x90 HELLO: [pubkey(64)][now_ms_be64(8)] */
int vlink_mesh_encode_hello(const char *pubkey, uint64_t now_ms, uint8_t *out, size_t cap, size_t *out_len) {
    if (!valid_hex64(pubkey) || !out || !out_len || cap < 72u) return -1;
    memcpy(out, pubkey, 64u);
    put_be64(out + 64u, now_ms);
    *out_len = 72u;
    return 0;
}

/* 0x91 UPSERT: [pubkey(64)][exit(1)][hlen(1)][slen(1)][rlen(1)][upsert_gen_be64(8)][hostname][site_id][role][mac(32)] */
int vlink_mesh_encode_upsert(const vlink_mesh_node *node, const uint8_t ctrl_key[32],
                             uint8_t *out, size_t cap, size_t *out_len) {
    if (!node || !is_nonzero_key32(ctrl_key) || !out || !out_len || !valid_hex64(node->pubkey) ||
        !valid_label(node->hostname, 32u) || !valid_label(node->site_id, 32u) || !valid_role(node->role) ||
        node->upsert_gen == UINT64_MAX)
        return -1;
    uint64_t gen = node->upsert_gen ? node->upsert_gen : 1u;
    size_t hl = strlen(node->hostname), sl = strlen(node->site_id), rl = strlen(node->role);
    size_t body_len = 76u + hl + sl + rl;
    if (body_len + VLINK_MESH_MAC_LEN > cap) return -1;
    memcpy(out, node->pubkey, 64u);
    out[64] = node->is_exit_node ? 1u : 0u;
    out[65] = (uint8_t)hl;
    out[66] = (uint8_t)sl;
    out[67] = (uint8_t)rl;
    put_be64(out + 68u, gen);
    memcpy(out + 76u, node->hostname, hl);
    memcpy(out + 76u + hl, node->site_id, sl);
    memcpy(out + 76u + hl + sl, node->role, rl);
    ctrl_mac(ctrl_key, VLINK_MESH_MSG_UPSERT, out, body_len, out + body_len);
    *out_len = body_len + VLINK_MESH_MAC_LEN;
    return 0;
}

/* 0x92 REVOKE: [pubkey(64)][gen_be64(8)][mac(32)] */
int vlink_mesh_encode_revoke(const char *pubkey, uint64_t gen, const uint8_t ctrl_key[32],
                             uint8_t *out, size_t cap, size_t *out_len) {
    if (!valid_hex64(pubkey) || !is_nonzero_key32(ctrl_key) || !out || !out_len ||
        cap < 72u + VLINK_MESH_MAC_LEN) return -1;
    memcpy(out, pubkey, 64u);
    put_be64(out + 64u, gen);
    ctrl_mac(ctrl_key, VLINK_MESH_MSG_REVOKE, out, 72u, out + 72u);
    *out_len = 72u + VLINK_MESH_MAC_LEN;
    return 0;
}

/* 0x93 SDP_SIGNAL: [from_pubkey(64)][sdp_len_be16(2)][sdp...] */
int vlink_mesh_encode_sdp(const char *from_pubkey, const uint8_t *sdp, size_t sdp_len,
                          uint8_t *out, size_t cap, size_t *out_len) {
    if (!valid_hex64(from_pubkey) || !sdp || sdp_len == 0 || sdp_len > VLINK_MESH_MAX_SDP ||
        !out || !out_len || cap < 66u + sdp_len) return -1;
    memcpy(out, from_pubkey, 64u);
    out[64] = (uint8_t)(sdp_len >> 8);
    out[65] = (uint8_t)(sdp_len & 0xffu);
    memcpy(out + 66u, sdp, sdp_len);
    *out_len = 66u + sdp_len;
    return 0;
}

static int verify_ctrl_mac(const vlink_mesh_roster *r, uint8_t msg_type,
                           const uint8_t *payload, size_t len) {
    if (!r->has_ctrl_key || len <= VLINK_MESH_MAC_LEN) return 0;
    size_t body_len = len - VLINK_MESH_MAC_LEN;
    uint8_t expect[VLINK_MESH_MAC_LEN];
    ctrl_mac(r->ctrl_key, msg_type, payload, body_len, expect);
    int ok = (crypto_verify32(expect, payload + body_len) == 0);
    crypto_wipe(expect, sizeof expect);
    return ok;
}

int vlink_mesh_roster_set_auth_peer(vlink_mesh_roster *r, const char *peer_pubkey) {
    if (!r) return -1;
    if (!peer_pubkey || !*peer_pubkey) {
        r->auth_peer[0] = '\0';
        return 0;
    }
    if (!valid_hex64(peer_pubkey)) return -1;
    memcpy(r->auth_peer, peer_pubkey, 65u);
    return 0;
}

static int mesh_ext_handler(void *ctx, uint8_t msg_type, const uint8_t *payload, size_t len) {
    vlink_mesh_roster *r = (vlink_mesh_roster *)ctx;
    if (!r || !payload) return -1;

    if (msg_type == VLINK_MESH_MSG_HELLO) {
        if (len != 72u) return -1;
        char pub[65];
        memcpy(pub, payload, 64u); pub[64] = '\0';
        if (!valid_hex64(pub) || vlink_mesh_is_revoked(r, pub)) return -1;
        if (r->auth_peer[0] && strcmp(pub, r->auth_peer) != 0) return -1;
        uint64_t ts = get_be64(payload + 64u);
        if (ts == 0 || ts == UINT64_MAX) return -1;
        for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
            if (r->nodes[i].used && strcmp(r->nodes[i].pubkey, pub) == 0) {
                if (ts > r->nodes[i].last_seen_ms) r->nodes[i].last_seen_ms = ts;
                return 0;
            }
        }
        return -1; /* Unknown peer */
    }
    if (msg_type == VLINK_MESH_MSG_UPSERT) {
        if (!verify_ctrl_mac(r, msg_type, payload, len)) return -1;
        size_t body_len = len - VLINK_MESH_MAC_LEN;
        if (body_len < 76u) return -1;
        char pub[65], host[32], site[32], role[16];
        memcpy(pub, payload, 64u); pub[64] = '\0';
        uint8_t is_exit = payload[64];
        size_t hl = payload[65], sl = payload[66], rl = payload[67];
        uint64_t gen = get_be64(payload + 68u);
        if (gen == 0 || gen == UINT64_MAX) return -1;
        if (hl == 0 || hl >= sizeof host || sl == 0 || sl >= sizeof site ||
            rl == 0 || rl >= sizeof role || 76u + hl + sl + rl != body_len) return -1;
        if (memchr(payload + 76u, 0, hl) || memchr(payload + 76u + hl, 0, sl) ||
            memchr(payload + 76u + hl + sl, 0, rl)) return -1; /* Reject embedded NUL smuggling */
        memcpy(host, payload + 76u, hl); host[hl] = '\0';
        memcpy(site, payload + 76u + hl, sl); site[sl] = '\0';
        memcpy(role, payload + 76u + hl + sl, rl); role[rl] = '\0';
        /* Strictly monotonic per-node upsert_gen prevents replaying an older privileged UPSERT */
        const vlink_mesh_node *existing = vlink_mesh_lookup_key(r, pub);
        if (existing && gen <= existing->upsert_gen) return -1;
        if (vlink_mesh_roster_upsert(r, pub, host, site, role, is_exit, 0) != 0) return -1;
        for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
            if (r->nodes[i].used && strcmp(r->nodes[i].pubkey, pub) == 0) {
                r->nodes[i].upsert_gen = gen;
                break;
            }
        }
        return 0;
    }
    if (msg_type == VLINK_MESH_MSG_REVOKE) {
        if (len != 72u + VLINK_MESH_MAC_LEN || !verify_ctrl_mac(r, msg_type, payload, len)) return -1;
        char pub[65];
        memcpy(pub, payload, 64u); pub[64] = '\0';
        uint64_t gen = get_be64(payload + 64u);
        return vlink_mesh_roster_revoke(r, pub, gen);
    }
    if (msg_type == VLINK_MESH_MSG_SDP_SIGNAL) {
        if (len < 67u) return -1;
        char pub[65];
        memcpy(pub, payload, 64u); pub[64] = '\0';
        if (!valid_hex64(pub) || vlink_mesh_is_revoked(r, pub)) return -1;
        if (r->auth_peer[0] && strcmp(pub, r->auth_peer) != 0) return -1;
        /* Only known, active roster peers may exchange WebRTC SDP signals! */
        const vlink_mesh_node *n = vlink_mesh_lookup_key(r, pub);
        if (!n || n->revoked) return -1;
        size_t slen = ((size_t)payload[64] << 8) | payload[65];
        if (slen == 0 || slen > VLINK_MESH_MAX_SDP || 66u + slen != len) return -1;
        if (r->on_sdp) r->on_sdp(r->sdp_ctx, pub, payload + 66u, slen);
        return 0;
    }
    return -1;
}

int vlink_mesh_ctrl_register(vlink_ext_registry *reg, vlink_mesh_roster *roster) {
    if (!reg || !roster) return -1;
    return vlink_ext_register(reg, "mesh.ctrl.v1", VLINK_MESH_CAP_BIT,
                              VLINK_MESH_MSG_MIN, VLINK_MESH_MSG_MAX,
                              mesh_ext_handler, roster);
}
