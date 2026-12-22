#ifndef VERYLINK_RS_H
#define VERYLINK_RS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Drop-in C ABI header for `libverylink_ffi.a` (Rust `rust-core` workspace). */
int32_t vlink_rs_cookie_mint(const uint8_t *key_ptr, uint64_t now_s,
                             const uint8_t *addr, size_t addr_len,
                             uint16_t port, uint8_t *out_cookie);
int32_t vlink_rs_cookie_verify(const uint8_t *key_ptr, uint64_t now_s,
                               const uint8_t *addr, size_t addr_len,
                               uint16_t port, const uint8_t *cookie_in);
int32_t vlink_rs_group_derive_psk(const uint8_t *code, size_t code_len, uint8_t *out_psk);
uint32_t vlink_rs_negotiate_caps(int32_t low_memory, uint32_t peer_caps,
                                 uint32_t peer_max_win, uint32_t *out_max_win);

#ifdef __cplusplus
}
#endif
#endif
