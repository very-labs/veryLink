#ifndef VLINK_HOLEPUNCH_H
#define VLINK_HOLEPUNCH_H

#include <stddef.h>
#include <stdint.h>
#include <vlink/endpoint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * UDP hole punching (docs/03 §5.5): both peers send a small punch datagram to
 * an agreed candidate. A reply only signals reachability on this socket;
 * it is not proof of identity or reachability on a different socket.
 */
#define VLINK_HP_ID 32

typedef struct vlink_hp_addr {
    uint32_t ip;
    uint16_t port;
} vlink_hp_addr;

typedef struct vlink_holepunch vlink_holepunch;

/* Numeric bind address; :: selects dual stack. Port 0 is ephemeral. */
vlink_holepunch *vlink_hp_bind(const char *host, uint16_t port, const uint8_t id[VLINK_HP_ID], uint32_t nonce);
int vlink_hp_send_endpoint(vlink_holepunch *h, const vlink_endpoint *to);
/* 1 for a matching probe/reply, 0 if none, -1 on API or I/O error.
 * Output arguments are optional and remain untouched unless returning 1. */
int vlink_hp_poll_endpoint(vlink_holepunch *h, vlink_endpoint *from, uint8_t peer[VLINK_HP_ID],
                           int *is_reply);

vlink_holepunch *vlink_hp_open(uint16_t bind_port, const uint8_t id[VLINK_HP_ID], uint32_t nonce);
void vlink_hp_close(vlink_holepunch *h);
int vlink_hp_fd(const vlink_holepunch *h);
uint16_t vlink_hp_port(const vlink_holepunch *h);

/* IPv4 compatibility calls. */
int vlink_hp_punch(vlink_holepunch *h, const vlink_hp_addr *to);
/* 1 = a punch or reply arrived; from/peer/is_reply are filled. Replies are
 * sent automatically for incoming punches. */
int vlink_hp_poll(vlink_holepunch *h, vlink_hp_addr *from, uint8_t peer[VLINK_HP_ID],
                  int *is_reply);

#ifdef __cplusplus
}
#endif

#endif
