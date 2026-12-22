#ifndef VLINK_RENDEZVOUS_H
#define VLINK_RENDEZVOUS_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif
#include <stddef.h>
#include <stdint.h>
#include <vlink/endpoint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Rendezvous and relay (docs/03 §5.6): a tiny UDP service that remembers
 * where a peer was last seen and forwards datagrams between peers behind NAT.
 * Messages are self-describing binary; see rendezvous.c for the layout.
 */
#define VLINK_RV_ID 32

typedef struct vlink_rv_addr {
    uint32_t ip; /* IPv4 in host order */
    uint16_t port;
} vlink_rv_addr;

typedef struct vlink_rv_server vlink_rv_server;
typedef struct vlink_rv_client vlink_rv_client;

/* ---- server ---- */
/* Each instance has its own registrations. Both roles accept REGISTER;
 * only coordinators answer LOOKUP, only relays forward datagrams. RV01/02
 * carry no admission credentials: use only on trusted test networks. */
typedef enum vlink_rv_role {
    VLINK_RV_COORDINATOR = 1,
    VLINK_RV_RELAY = 2
} vlink_rv_role;
vlink_rv_server *vlink_rv_server_bind_role(const char *host, uint16_t port, vlink_rv_role role);
/* Legacy bind/open combine both functions in one registration table. */
/* Numeric address. :: accepts IPv4 and IPv6; both RV01 and RV02 are served. */
vlink_rv_server *vlink_rv_server_bind(const char *host, uint16_t port);
vlink_rv_server *vlink_rv_server_open(uint16_t port);
void vlink_rv_server_close(vlink_rv_server *s);
int vlink_rv_server_fd(const vlink_rv_server *s);
uint16_t vlink_rv_server_port(const vlink_rv_server *s);
/* Services one datagram (register/lookup/relay). Returns 1 if handled. */
int vlink_rv_server_poll(vlink_rv_server *s);

/* ---- client ---- */
/* RV02: either address family can look up either family. Use poll_endpoint
 * with this constructor. Legacy open/poll use RV01 (IPv4 only). */
vlink_rv_client *vlink_rv_client_open_endpoint(const vlink_endpoint *server);
/* 1 = lookup result, including misses (observed.family == 0), 0 otherwise.
 * The ID identifies the lookup target, not an authenticated identity. */
int vlink_rv_client_poll_endpoint(vlink_rv_client *c, uint8_t id[VLINK_RV_ID], vlink_endpoint *observed);
vlink_rv_client *vlink_rv_client_open(const struct sockaddr_in *server);
void vlink_rv_client_close(vlink_rv_client *c);
int vlink_rv_client_fd(const vlink_rv_client *c);
uint16_t vlink_rv_client_port(const vlink_rv_client *c);

int vlink_rv_client_register(vlink_rv_client *c, const uint8_t id[VLINK_RV_ID], uint16_t ttl_s);
int vlink_rv_client_lookup(vlink_rv_client *c, const uint8_t id[VLINK_RV_ID]);
/* 1 = a lookup result arrived; fills addrs[] and the observed public address. */
int vlink_rv_client_poll(vlink_rv_client *c, vlink_rv_addr *addrs, int max,
                         vlink_rv_addr *observed);

/* Relay through the server: dst id + opaque payload. */
int vlink_rv_client_relay(vlink_rv_client *c, const uint8_t dst[VLINK_RV_ID],
                          const void *payload, size_t len);
/* Bytes of a relayed payload addressed to us, 0 when none. */
size_t vlink_rv_client_recv_relay(vlink_rv_client *c, uint8_t from[VLINK_RV_ID], void *buf,
                                  size_t cap);

#ifdef __cplusplus
}
#endif

#endif
