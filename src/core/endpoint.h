#ifndef VLINK_CORE_ENDPOINT_H
#define VLINK_CORE_ENDPOINT_H

#include "platform/vlink_os.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <vlink/endpoint.h>

/* Private numeric socket endpoint. Never serialized or exposed in the C ABI. */
typedef union {
    struct sockaddr sa;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
} vl_endpoint;

static inline socklen_t ep_len(const vl_endpoint *ep) {
    return ep->sa.sa_family == AF_INET6 ? sizeof ep->v6 : sizeof ep->v4;
}

#define VL_HOST_CAP (INET6_ADDRSTRLEN + IF_NAMESIZE + 11)

static inline uint32_t ep_zone(const char *zone) {
    if (!*zone || strlen(zone) >= IF_NAMESIZE || strchr(zone, '%')) return 0;
    if (strspn(zone, "0123456789") != strlen(zone)) return if_nametoindex(zone);
    uint32_t index = 0;
    for (; *zone; zone++) {
        unsigned digit = (unsigned)(*zone - '0');
        if (index > (UINT32_MAX - digit) / 10) return 0;
        index = index * 10 + digit;
    }
    char name[IF_NAMESIZE];
    return index && if_indextoname(index, name) ? index : 0;
}

static inline int ep_parse(vl_endpoint *ep, const char *host, uint16_t port) {
    memset(ep, 0, sizeof *ep);
    if (!host) return 0;
    if (inet_pton(AF_INET, host, &ep->v4.sin_addr) == 1) {
        ep->v4.sin_family = AF_INET;
        ep->v4.sin_port = htons(port);
    } else {
        char ip[INET6_ADDRSTRLEN];
        const char *zone = strchr(host, '%');
        if (zone) {
            size_t len = (size_t)(zone - host);
            if (!len || len >= sizeof ip) return 0;
            memcpy(ip, host, len);
            ip[len] = 0;
            host = ip;
        }
        if (inet_pton(AF_INET6, host, &ep->v6.sin6_addr) != 1) return 0;
        if (zone) {
            if (!IN6_IS_ADDR_LINKLOCAL(&ep->v6.sin6_addr) && !IN6_IS_ADDR_MC_LINKLOCAL(&ep->v6.sin6_addr)) return 0;
            ep->v6.sin6_scope_id = ep_zone(zone + 1);
            if (!ep->v6.sin6_scope_id) return 0;
        } else if (IN6_IS_ADDR_LINKLOCAL(&ep->v6.sin6_addr)) return 0;
        ep->v6.sin6_family = AF_INET6;
        ep->v6.sin6_port = htons(port);
    }
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    ep->sa.sa_len = (uint8_t)ep_len(ep);
#endif
    return 1;
}

static inline int ep_host(const vl_endpoint *ep, char *out, size_t cap) {
    if (ep->sa.sa_family == AF_INET)
        return inet_ntop(AF_INET, &ep->v4.sin_addr, out, (socklen_t)cap) != NULL;
    char ip[INET6_ADDRSTRLEN];
    if (ep->sa.sa_family != AF_INET6 || !inet_ntop(AF_INET6, &ep->v6.sin6_addr, ip, sizeof ip)) return 0;
    int n = ep->v6.sin6_scope_id ? snprintf(out, cap, "%s%%%u", ip, (unsigned)ep->v6.sin6_scope_id)
                                 : snprintf(out, cap, "%s", ip);
    return n >= 0 && (size_t)n < cap;
}

/* Match the kernel's representation of IPv4 packets on a dual-stack socket. */
static inline int ep_for_udp(vl_endpoint *ep, int family, int dual) {
    if (ep->sa.sa_family == family)
        return family == AF_INET || dual || !IN6_IS_ADDR_V4MAPPED(&ep->v6.sin6_addr);
    if (!dual || family != AF_INET6 || ep->sa.sa_family != AF_INET) return 0;
    struct sockaddr_in v4 = ep->v4;
    memset(ep, 0, sizeof *ep);
    ep->v6.sin6_family = AF_INET6;
    ep->v6.sin6_port = v4.sin_port;
    ep->v6.sin6_addr.s6_addr[10] = ep->v6.sin6_addr.s6_addr[11] = 0xff;
    memcpy(&ep->v6.sin6_addr.s6_addr[12], &v4.sin_addr, 4);
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    ep->sa.sa_len = (uint8_t)ep_len(ep);
#endif
    return 1;
}

static inline int same_peer(const vl_endpoint *a, const vl_endpoint *b) {
    if (a->sa.sa_family != b->sa.sa_family) return 0;
    if (a->sa.sa_family == AF_INET6)
        return a->v6.sin6_scope_id == b->v6.sin6_scope_id && a->v6.sin6_port == b->v6.sin6_port &&
               IN6_ARE_ADDR_EQUAL(&a->v6.sin6_addr, &b->v6.sin6_addr);
    return a->v4.sin_port == b->v4.sin_port && a->v4.sin_addr.s_addr == b->v4.sin_addr.s_addr;
}

static inline int ep_import(vl_endpoint *ep, const vlink_endpoint *in) {
    if (!in) return 0;
    memset(ep, 0, sizeof *ep);
    if (in->family == VLINK_IPV4) {
        if (in->scope_id) return 0;
        ep->v4.sin_family = AF_INET;
        ep->v4.sin_port = htons(in->port);
        memcpy(&ep->v4.sin_addr, in->address, 4);
    } else if (in->family == VLINK_IPV6) {
        ep->v6.sin6_family = AF_INET6;
        ep->v6.sin6_port = htons(in->port);
        ep->v6.sin6_scope_id = in->scope_id;
        memcpy(&ep->v6.sin6_addr, in->address, 16);
    } else return 0;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    ep->sa.sa_len = (uint8_t)ep_len(ep);
#endif
    return 1;
}

static inline int ep_export(const vl_endpoint *ep, vlink_endpoint *out) {
    *out = (vlink_endpoint){0};
    if (ep->sa.sa_family == AF_INET) {
        out->family = VLINK_IPV4;
        out->port = ntohs(ep->v4.sin_port);
        memcpy(out->address, &ep->v4.sin_addr, 4);
    } else if (ep->sa.sa_family == AF_INET6) {
        out->port = ntohs(ep->v6.sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&ep->v6.sin6_addr)) {
            out->family = VLINK_IPV4;
            memcpy(out->address, ep->v6.sin6_addr.s6_addr + 12, 4);
        } else {
            out->family = VLINK_IPV6;
            out->scope_id = ep->v6.sin6_scope_id;
            memcpy(out->address, &ep->v6.sin6_addr, 16);
        }
    } else return 0;
    return 1;
}

static inline int ep_bind(int fd, const vl_endpoint *ep, int dual) {
    int only = !dual;
    if (ep->sa.sa_family == AF_INET6 &&
        vl_sock_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only)) return -1;
    return vl_sock_bind(fd, &ep->sa, ep_len(ep));
}
#endif
