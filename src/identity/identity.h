#ifndef VLINK_IDENTITY_IDENTITY_H
#define VLINK_IDENTITY_IDENTITY_H

#include <stddef.h>
#include <stdint.h>
#include <vlink/peer.h>

/*
 * The device's long-term identity: an X25519 keypair plus a display name, and
 * the table of devices it has paired with. One directory per device, files
 * 0600 (docs/02 §6.2).
 *
 * The random source is injected so tests can pin the key; a real node passes
 * the platform CSPRNG.
 */

typedef struct vlink_identity vlink_identity;

typedef uint64_t (*vlink_rand_fn)(void *ctx);

vlink_identity *vlink_identity_open(const char *home, const char *name, vlink_rand_fn rng,
                                    void *rng_ctx, char *err, size_t err_len);
void vlink_identity_close(vlink_identity *id);

const char *vlink_identity_name(const vlink_identity *id);
const uint8_t *vlink_identity_pub(const vlink_identity *id);
const uint8_t *vlink_identity_secret(const vlink_identity *id);
/* 64 lowercase hex digits into `out` (65 bytes). */
void vlink_identity_pub_hex(const vlink_identity *id, char out[65]);

int vlink_identity_parse_id(const char *text, uint8_t pub[32]);

size_t vlink_identity_peer_count(const vlink_identity *id);
int vlink_identity_peer_at(const vlink_identity *id, size_t index, vlink_peer *out);
int vlink_identity_has_peer(const vlink_identity *id, const uint8_t pub[32]);
int vlink_identity_peer(const vlink_identity *id, const uint8_t pub[32], vlink_peer *out);
int vlink_identity_add_peer(vlink_identity *id, const uint8_t pub[32], const char *name,
                            const char *via, uint64_t now);
int vlink_identity_forget(vlink_identity *id, const uint8_t pub[32]);

#endif
