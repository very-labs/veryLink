#include "vlink_mesh_socks.h"
#include <ctype.h>
#include <string.h>

int vlink_mesh_socks_parse_greeting(const uint8_t *buf, size_t len, uint8_t out_reply[2]) {
    if (!buf || !out_reply) return -1;
    if (len < 2u) return 0; /* Need more bytes */
    if (buf[0] != 0x05u) {
        out_reply[0] = 0x05u; out_reply[1] = 0xffu;
        return -1;
    }
    size_t nmethods = buf[1];
    if (nmethods == 0u) {
        out_reply[0] = 0x05u; out_reply[1] = 0xffu;
        return -1;
    }
    if (len < 2u + nmethods) return 0;
    int has_noauth = 0;
    for (size_t i = 0; i < nmethods; ++i) {
        if (buf[2u + i] == 0x00u) { has_noauth = 1; break; }
    }
    out_reply[0] = 0x05u;
    out_reply[1] = has_noauth ? 0x00u : 0xffu;
    return has_noauth ? (int)(2u + nmethods) : -1;
}

static int valid_domain(const uint8_t *s, size_t n) {
    if (!s || n == 0 || n >= 255u) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'))
            return 0;
    }
    return s[0] != '.' && s[0] != '-';
}

int vlink_mesh_socks_parse_connect(const uint8_t *buf, size_t len,
                                   vlink_socks_target *out_target, vlink_socks_reply *out_rep) {
    if (!buf || !out_target || !out_rep) return -1;
    *out_rep = VLINK_SOCKS_REP_GENERAL_FAILURE;
    if (len < 4u) return 0;
    if (buf[0] != 0x05u || buf[2] != 0x00u) return -1;
    if (buf[1] != 0x01u) { /* Only TCP CONNECT supported */
        *out_rep = VLINK_SOCKS_REP_CMD_UNSUPPORTED;
        return -1;
    }
    memset(out_target, 0, sizeof *out_target);
    uint8_t atyp = buf[3];
    size_t need = 0;
    if (atyp == VLINK_SOCKS_ATYP_IPV4) {
        need = 4u + 4u + 2u;
        if (len < need) return 0;
        out_target->atyp = VLINK_SOCKS_ATYP_IPV4;
        memcpy(out_target->ip, buf + 4u, 4u);
        out_target->port = (uint16_t)(((uint16_t)buf[8] << 8) | buf[9]);
    } else if (atyp == VLINK_SOCKS_ATYP_IPV6) {
        need = 4u + 16u + 2u;
        if (len < need) return 0;
        out_target->atyp = VLINK_SOCKS_ATYP_IPV6;
        memcpy(out_target->ip, buf + 4u, 16u);
        out_target->port = (uint16_t)(((uint16_t)buf[20] << 8) | buf[21]);
    } else if (atyp == VLINK_SOCKS_ATYP_DOMAIN) {
        if (len < 5u) return 0;
        size_t dlen = buf[4];
        need = 5u + dlen + 2u;
        if (dlen == 0 || dlen >= sizeof(out_target->domain)) {
            *out_rep = VLINK_SOCKS_REP_ATYP_UNSUPPORTED;
            return -1;
        }
        if (len < need) return 0;
        if (!valid_domain(buf + 5u, dlen)) {
            *out_rep = VLINK_SOCKS_REP_NOT_ALLOWED;
            return -1;
        }
        out_target->atyp = VLINK_SOCKS_ATYP_DOMAIN;
        for (size_t i = 0; i < dlen; ++i)
            out_target->domain[i] = (char)tolower((unsigned char)buf[5u + i]);
        while (dlen > 0 && out_target->domain[dlen - 1u] == '.') dlen--; /* Strip trailing DNS root dot */
        if (dlen == 0) {
            *out_rep = VLINK_SOCKS_REP_NOT_ALLOWED;
            return -1;
        }
        out_target->domain[dlen] = '\0';
        out_target->port = (uint16_t)(((uint16_t)buf[5u + buf[4]] << 8) | buf[6u + buf[4]]);
    } else {
        *out_rep = VLINK_SOCKS_REP_ATYP_UNSUPPORTED;
        return -1;
    }
    if (out_target->port == 0u) {
        *out_rep = VLINK_SOCKS_REP_NOT_ALLOWED;
        return -1;
    }
    *out_rep = VLINK_SOCKS_REP_OK;
    return (int)need;
}

int vlink_mesh_socks_build_reply(vlink_socks_reply rep, uint8_t out[10]) {
    if (!out) return -1;
    memset(out, 0, 10u);
    out[0] = 0x05u;
    out[1] = (uint8_t)rep;
    out[3] = 0x01u; /* IPv4 0.0.0.0:0 */
    return 10;
}

static int is_ipv4_loopback(const uint8_t ip[4]) {
    return ip[0] == 127u || ip[0] == 0u; /* 127.0.0.0/8 & 0.0.0.0/8 */
}

static int is_ipv4_private(const uint8_t ip[4]) {
    return ip[0] == 10u || (ip[0] == 172u && (ip[1] & 0xf0u) == 16u) ||
           (ip[0] == 192u && ip[1] == 168u);
}

static int is_ipv6_loopback_or_unspec(const uint8_t ip[16]) {
    for (int i = 0; i < 15; ++i) if (ip[i] != 0) return 0;
    return ip[15] == 0u || ip[15] == 1u;
}

static int is_ipv6_mapped_v4(const uint8_t ip[16]) {
    for (int i = 0; i < 10; ++i) if (ip[i] != 0) return 0;
    return ip[10] == 0xffu && ip[11] == 0xffu;
}

static int parse_literal_ipv4(const char *s, uint8_t out[4]) {
    unsigned oct = 0, val = 0, digits = 0;
    for (const char *p = s; ; ++p) {
        if (*p >= '0' && *p <= '9') {
            /* Reject leading zeros (e.g. "010.8.8.8") to prevent decimal-vs-octal getaddrinfo SSRF bypass */
            if (digits == 1u && val == 0u) return 0;
            val = val * 10u + (unsigned)(*p - '0');
            if (val > 255u || ++digits > 3u) return 0;
        } else if (*p == '.' || *p == '\0') {
            if (digits == 0 || oct >= 4u) return 0;
            out[oct++] = (uint8_t)val;
            val = 0; digits = 0;
            if (*p == '\0') return oct == 4u;
        } else {
            return 0;
        }
    }
}

static vlink_socks_reply route_ipv4(const uint8_t ip[4], const vlink_socks_policy *policy,
                                    const vlink_mesh_roster *roster,
                                    const vlink_mesh_node **out_peer) {
    if (ip[0] == 100u && (ip[1] & 0xc0u) == 64u) {
        const vlink_mesh_node *n = roster ? vlink_mesh_lookup_vip(roster, ip) : NULL;
        if (!n) return VLINK_SOCKS_REP_HOST_UNREACHABLE;
        if (out_peer) *out_peer = n;
        return VLINK_SOCKS_REP_OK;
    }
    if (is_ipv4_loopback(ip))
        return policy->allow_loopback ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
    if (ip[0] == 169u && ip[1] == 254u) return VLINK_SOCKS_REP_NOT_ALLOWED; /* Link-local / Cloud IMDS */
    if (ip[0] >= 224u) return VLINK_SOCKS_REP_NOT_ALLOWED;                 /* Multicast / reserved */
    if (is_ipv4_private(ip))
        return policy->allow_private_lan ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
    return policy->allow_exit_node ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
}

/* Reject numeric/hex/octal TLD (e.g. "0x7f.0.0.1", "127.1", "2130706433", "0177.0.0.1") — no public DNS TLD is numeric. */
static int has_numeric_or_hex_tld(const char *s) {
    const char *last = strrchr(s, '.');
    const char *tld = last ? last + 1 : s;
    if (!*tld) return 1;
    if (tld[0] == '0' && (tld[1] == 'x' || tld[1] == 'X') && tld[2] != '\0') {
        for (const char *p = tld + 2; *p; ++p)
            if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return 0;
        return 1;
    }
    for (const char *p = tld; *p; ++p)
        if (!(*p >= '0' && *p <= '9')) return 0;
    return 1;
}

vlink_socks_reply vlink_mesh_socks_route(const vlink_socks_target *target,
                                         const vlink_socks_policy *policy,
                                         const vlink_mesh_roster *roster,
                                         const vlink_mesh_node **out_peer) {
    if (out_peer) *out_peer = NULL;
    if (!target || !policy || target->port == 0u) return VLINK_SOCKS_REP_NOT_ALLOWED;

    if (target->atyp == VLINK_SOCKS_ATYP_IPV4) {
        return route_ipv4(target->ip, policy, roster, out_peer);
    }
    if (target->atyp == VLINK_SOCKS_ATYP_DOMAIN) {
        /* Normalize lowercase & strip trailing dot defensively even if caller constructed struct directly */
        char dom[256];
        size_t dl = 0;
        while (target->domain[dl] && dl < sizeof(dom) - 1u) {
            dom[dl] = (char)tolower((unsigned char)target->domain[dl]);
            dl++;
        }
        if (target->domain[dl] != '\0') return VLINK_SOCKS_REP_NOT_ALLOWED;
        while (dl > 0 && dom[dl - 1u] == '.') dl--;
        if (dl == 0) return VLINK_SOCKS_REP_NOT_ALLOWED;
        dom[dl] = '\0';

        uint8_t lit4[4];
        if (parse_literal_ipv4(dom, lit4)) {
            return route_ipv4(lit4, policy, roster, out_peer);
        }
        if (strcmp(dom, "localhost") == 0 ||
            (dl > 10u && strcmp(dom + dl - 10u, ".localhost") == 0)) {
            return policy->allow_loopback ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
        }
        /* Reject numeric/octal/hex IP smuggling forms BEFORE bare-label MagicDNS (blocks "010.8.8.8", "2130706433", "0x7f.1") */
        if (has_numeric_or_hex_tld(dom)) return VLINK_SOCKS_REP_NOT_ALLOWED;
        if ((dl > 6u && strcmp(dom + dl - 6u, ".vlink") == 0) ||
            strchr(dom, '.') == NULL) {
            const vlink_mesh_node *n = roster ? vlink_mesh_lookup_host(roster, dom) : NULL;
            if (!n) return VLINK_SOCKS_REP_HOST_UNREACHABLE;
            if (out_peer) *out_peer = n;
            return VLINK_SOCKS_REP_OK;
        }
        return policy->allow_exit_node ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
    }
    if (target->atyp == VLINK_SOCKS_ATYP_IPV6) {
        if (is_ipv6_loopback_or_unspec(target->ip))
            return policy->allow_loopback ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
        if (is_ipv6_mapped_v4(target->ip)) {
            return route_ipv4(target->ip + 12u, policy, roster, out_peer);
        }
        /* Reject IPv4-compatible ::/96 and IPv4-translated ::ffff:0:0:0/96 (embedded IPv4 SSRF) */
        {
            static const uint8_t z12[12] = {0};
            static const uint8_t v4t[12] = {0,0,0,0, 0,0,0,0, 0xff,0xff,0,0};
            if (memcmp(target->ip, z12, 12u) == 0 || memcmp(target->ip, v4t, 12u) == 0)
                return VLINK_SOCKS_REP_NOT_ALLOWED;
        }
        /* Reject 6to4 (2002::/16) and Teredo (2001::/32) which embed arbitrary IPv4 targets */
        if (target->ip[0] == 0x20u && target->ip[1] == 0x02u) return VLINK_SOCKS_REP_NOT_ALLOWED;
        if (target->ip[0] == 0x20u && target->ip[1] == 0x01u && target->ip[2] == 0x00u && target->ip[3] == 0x00u)
            return VLINK_SOCKS_REP_NOT_ALLOWED;
        /* Reject NAT64 well-known prefix 64:ff9b::/96 (can smuggle IPv4 loopback/IMDS!) */
        if (target->ip[0] == 0x00u && target->ip[1] == 0x64u && target->ip[2] == 0xffu && target->ip[3] == 0x9bu)
            return VLINK_SOCKS_REP_NOT_ALLOWED;
        /* Unconditionally reject AWS EC2 IPv6 IMDS (fd00:ec2::/32) BEFORE fc00::/7 private LAN check */
        if (target->ip[0] == 0xfdu && target->ip[1] == 0x00u && target->ip[2] == 0x0eu && target->ip[3] == 0xc2u)
            return VLINK_SOCKS_REP_NOT_ALLOWED;
        if (target->ip[0] == 0xfeu && (target->ip[1] & 0xc0u) == 0x80u) return VLINK_SOCKS_REP_NOT_ALLOWED;
        if (target->ip[0] == 0xfeu && (target->ip[1] & 0xc0u) == 0xc0u) return VLINK_SOCKS_REP_NOT_ALLOWED; /* fec0::/10 */
        if (target->ip[0] == 0xffu) return VLINK_SOCKS_REP_NOT_ALLOWED;
        if ((target->ip[0] & 0xfeu) == 0xfcu)
            return policy->allow_private_lan ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
        return policy->allow_exit_node ? VLINK_SOCKS_REP_OK : VLINK_SOCKS_REP_NOT_ALLOWED;
    }
    return VLINK_SOCKS_REP_ATYP_UNSUPPORTED;
}
