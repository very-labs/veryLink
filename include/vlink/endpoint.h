#ifndef VLINK_ENDPOINT_H
#define VLINK_ENDPOINT_H

#include <stdint.h>

/* Numeric IP endpoint independent of OS socket layouts. Never serialize the
 * struct directly. Port and scope are host order, address bytes network order.
 * IPv4 uses the first four bytes; zero the rest. Scope is local to the host. */
enum { VLINK_IPV4 = 4, VLINK_IPV6 = 6 };
typedef struct vlink_endpoint {
    uint8_t family;
    uint8_t address[16];
    uint16_t port;
    uint32_t scope_id;
} vlink_endpoint;

#endif
