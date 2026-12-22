#ifndef VLINK_SHORTCODE_H
#define VLINK_SHORTCODE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Zero-Account Ephemeral Short-Code Pairing & Brute-Force-Locked Ticket (`vlink_shortcode`, docs/37):
 * - Pure ISO C11 public header (ZERO OS headers leaked).
 * - Formats caller-supplied CSPRNG entropy into 6-digit (`NNN-NNN`) or 8-char standard Crockford
 *   Base32 (`XXXX-XXXX`: 0-9 + A-Z excluding I/L/O/U; input normalizes O->0 and I/L->1).
 * - Derives a 32-byte domain-separated stretched BLAKE2b-256 ephemeral PSK verified in constant
 *   time (must be verified online inside an encrypted/PAKE transport so 3-attempt burn protects it).
 */

#define VLINK_SC_CODE_MAX     16u
#define VLINK_SC_MAX_ATTEMPTS 3u

typedef enum vlink_sc_format {
    VLINK_SC_DIGITS_6 = 0,     /* "482-917" (6 decimal digits, 20 bits -> guarded by 3-try burn + 120s TTL) */
    VLINK_SC_BASE32_8 = 1      /* "K7P4-X92M" (8 Crockford Base32 chars, 40 bits entropy) */
} vlink_sc_format;

typedef struct vlink_sc_ticket {
    int active;
    uint8_t  host_id[32];      /* Host public key bound into KDF */
    uint8_t  salt[16];         /* Per-ticket random salt */
    uint8_t  psk[32];          /* Derived ephemeral PSK (zeroed immediately on burn/consume) */
    uint64_t created_ms;
    uint64_t expires_ms;
    uint8_t  failed_attempts;
    uint8_t  max_attempts;     /* Default 3 */
} vlink_sc_ticket;

/* Format `entropy[16]` (CSPRNG) into human-typable code string (`out_code`, cap >= 16) and
 * initialize a brute-force-locked `vlink_sc_ticket`. Returns 0 on success, -1 on invalid args. */
int vlink_sc_create(vlink_sc_ticket *t, vlink_sc_format fmt,
                    const uint8_t host_id[32], const uint8_t entropy[16], const uint8_t salt[16],
                    uint64_t now_ms, uint64_t ttl_ms,
                    char *out_code, size_t out_code_cap);

/* Derive the 32-byte ephemeral PSK from a user-entered short code (case-insensitive, ignores '-' and ' ').
 * Returns 0 on valid normalized code, -1 if code contains invalid characters/length. */
int vlink_sc_derive_psk(const char *user_code, vlink_sc_format fmt,
                        const uint8_t host_id[32], const uint8_t salt[16],
                        uint8_t out_psk[32]);

/* Constant-time ticket verification with automatic single-use consume & max-3-attempt auto-burn.
 * Returns 0 on match (ticket is consumed & zeroed), -1 on mismatch/expired/burned. */
int vlink_sc_verify_and_consume(vlink_sc_ticket *t, const uint8_t candidate_psk[32], uint64_t now_ms);

/* Explicitly wipe and deactivate a ticket. */
void vlink_sc_burn(vlink_sc_ticket *t);

#ifdef __cplusplus
}
#endif
#endif
