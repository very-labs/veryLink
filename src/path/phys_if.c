#include "vlink_phys_if.h"
#include "vlink/path/stun.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <ctype.h>
#include <stdlib.h>

static int ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) ++i;
        if (i == nlen) return 1;
    }
    return 0;
}

static int win_is_global_v6(const uint8_t a[16]) {
    if ((a[0] & 0xe0u) != 0x20u) return 0; /* Strictly require IANA global unicast 2000::/3 */
    if (a[0] == 0x20u && a[1] == 0x01u && a[2] == 0x0du && a[3] == 0xb8u) return 0; /* 2001:db8::/32 doc */
    if (a[0] == 0x20u && a[1] == 0x01u && a[2] == 0x00u && a[3] == 0x00u) return 0; /* 2001::/32 Teredo */
    if (a[0] == 0x20u && a[1] == 0x02u) return 0;                                   /* 2002::/16 6to4 */
    return 1;
}

static int win_is_usable_v4(uint32_t ip) {
    uint32_t first = ip >> 24;
    if (first == 0u || first == 127u || first >= 224u) return 0; /* 0/8, 127/8, multicast+reserved 224..255 */
    if ((ip >> 16) == 0xa9feu) return 0;                         /* 169.254.0.0/16 APIPA */
    if ((ip & 0xfffe0000u) == 0xc6120000u) return 0;             /* 198.18.0.0/15 Fake-IP */
    return 1;
}

static int win_is_system_tunnel(const char *s) {
    static const char *const kSys[] = { "teredo", "isatap", "6to4", "ip-https", "pppoe" };
    for (size_t i = 0; i < sizeof(kSys) / sizeof(kSys[0]); ++i) {
        if (ci_contains(s, kSys[i])) return 1;
    }
    return 0;
}

static int win_is_vpn_desc(const char *s) {
    if (win_is_system_tunnel(s)) return 0;
    static const char *const kVpn[] = {
        "wintun", "wireguard", "tailscale", "tap-windows", "openvpn", "zerotier",
        "clash", "mihomo", "sing-box", "vpn", "fortinet", "cisco anyconnect",
        "pangp", "cloudflare", "nordlynx", "mullvad", "proton", "softether", "hamachi"
    };
    for (size_t i = 0; i < sizeof(kVpn) / sizeof(kVpn[0]); ++i) {
        if (ci_contains(s, kVpn[i])) return 1;
    }
    return 0;
}

int vlink_phys_is_virtual_name(const char *name) {
    if (!name || !*name) return 1;
    static const char *const kVirt[] = {
        "loopback", "vethernet", "hyper-v", "vmware", "virtualbox", "wsl", "docker",
        "teredo", "isatap", "6to4", "ip-https", "bluetooth", "microsoft wi-fi direct", "wan miniport"
    };
    if (win_is_vpn_desc(name)) return 1;
    for (size_t i = 0; i < sizeof(kVirt) / sizeof(kVirt[0]); ++i) {
        if (ci_contains(name, kVirt[i])) return 1;
    }
    return 0;
}

int vlink_phys_classify_name(const char *name) {
    if (!name || !*name) return VLINK_IF_UNKNOWN;
    if (ci_contains(name, "thunderbolt")) return VLINK_IF_THUNDERBOLT;
    if (ci_contains(name, "usb") || ci_contains(name, "rndis") || ci_contains(name, "ncm") ||
        ci_contains(name, "apple mobile device")) return VLINK_IF_USB_NIC;
    /* Check Wi-Fi BEFORE cellular so "Wi-Fi 5G" / "2.4G/5G" is never misclassified as 5G cellular! */
    if (ci_contains(name, "wi-fi") || ci_contains(name, "wifi") || ci_contains(name, "wireless") ||
        ci_contains(name, "wlan") || ci_contains(name, "802.11")) return VLINK_IF_WIFI;
    if (ci_contains(name, "cellular") || ci_contains(name, "wwan") || ci_contains(name, "lte") ||
        ci_contains(name, "mobile broadband")) return VLINK_IF_CELLULAR;
    if (ci_contains(name, "ethernet") || ci_contains(name, "realtek") || ci_contains(name, "intel") ||
        ci_contains(name, "gigabit")) return VLINK_IF_ETHERNET;
    return VLINK_IF_UNKNOWN;
}

static IP_ADAPTER_ADDRESSES *win_fetch_adapters(void) {
    ULONG buflen = 16384u;
    IP_ADAPTER_ADDRESSES *buf = NULL;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for (int tries = 0; tries < 3; ++tries) {
        if (buflen > (4u << 20)) break; /* Guard against pathological buffer growth */
        free(buf);
        buf = (IP_ADAPTER_ADDRESSES *)malloc(buflen);
        if (!buf) return NULL;
        ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, buf, &buflen);
        if (rc == ERROR_SUCCESS) return buf;
        if (rc != ERROR_BUFFER_OVERFLOW) break;
    }
    free(buf);
    return NULL;
}

static void win_wide_to_utf8(const WCHAR *w, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!w || !*w) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
    if (n <= 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cap > 1) {
        /* Truncate safely by limiting input WCHARs instead of blanking out long localized names */
        size_t max_w = (cap - 1u) / 3u;
        if (max_w > 0) {
            n = WideCharToMultiByte(CP_UTF8, 0, w, (int)max_w, out, (int)(cap - 1u), NULL, NULL);
            if (n > 0) out[n] = '\0';
            else out[0] = '\0';
        }
    }
    out[cap - 1] = '\0';
}

int vlink_phys_enumerate(vlink_phys_iface *out, int cap, int include_ipv6) {
    if (!out || cap <= 0) return 0;
    if (cap > VLINK_PHYS_MAX_IFACES) cap = VLINK_PHYS_MAX_IFACES;
    IP_ADAPTER_ADDRESSES *head = win_fetch_adapters();
    if (!head) return 0;

    int count = 0;
    for (IP_ADAPTER_ADDRESSES *a = head; a && count < cap; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL ||
            a->IfType == IF_TYPE_PROP_VIRTUAL) continue;

        char friendly[512], desc[512];
        win_wide_to_utf8(a->FriendlyName, friendly, sizeof friendly);
        win_wide_to_utf8(a->Description, desc, sizeof desc);
        if (!friendly[0] && !desc[0]) continue;
        if ((friendly[0] && vlink_phys_is_virtual_name(friendly)) ||
            (desc[0] && vlink_phys_is_virtual_name(desc))) continue;

        /* Trust authoritative OS IfType for Wi-Fi/Cellular before heuristic name matching */
        int kind = VLINK_IF_UNKNOWN;
        if (a->IfType == IF_TYPE_IEEE80211) kind = VLINK_IF_WIFI;
        else if (a->IfType == IF_TYPE_WWANPP || a->IfType == IF_TYPE_WWANPP2) kind = VLINK_IF_CELLULAR;
        if (kind == VLINK_IF_UNKNOWN) kind = vlink_phys_classify_name(desc);
        if (kind == VLINK_IF_UNKNOWN) kind = vlink_phys_classify_name(friendly);
        if (kind == VLINK_IF_UNKNOWN && a->IfType == IF_TYPE_ETHERNET_CSMACD) kind = VLINK_IF_ETHERNET;

        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u && count < cap; u = u->Next) {
            if (!u->Address.lpSockaddr || u->DadState != IpDadStatePreferred) continue;
            int fam = u->Address.lpSockaddr->sa_family;
            vlink_phys_iface entry;
            memset(&entry, 0, sizeof entry);
            snprintf(entry.name, sizeof entry.name, "%s", friendly[0] ? friendly : desc);
            entry.kind = kind;

            if (fam == AF_INET) {
                const struct sockaddr_in *sa = (const struct sockaddr_in *)u->Address.lpSockaddr;
                uint32_t ip = ntohl(sa->sin_addr.s_addr);
                if (!win_is_usable_v4(ip)) continue;
                entry.addr.family = VLINK_IPV4;
                memcpy(entry.addr.address, &sa->sin_addr, 4);
                out[count++] = entry;
            } else if (include_ipv6 && fam == AF_INET6) {
                const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)u->Address.lpSockaddr;
                if (!win_is_global_v6(sa6->sin6_addr.s6_addr)) continue;
                entry.addr.family = VLINK_IPV6;
                memcpy(entry.addr.address, &sa6->sin6_addr, 16);
                if (vlink_endpoint_is_fake_ip(&entry.addr)) continue;
                out[count++] = entry;
            }
        }
    }
    free(head);
    return count;
}

int vlink_phys_bind_udp(const vlink_phys_iface *iface, uint16_t port, uint16_t *actual_port) {
    if (!iface || (iface->addr.family != VLINK_IPV4 && iface->addr.family != VLINK_IPV6)) return -1;
    int af = (iface->addr.family == VLINK_IPV6) ? AF_INET6 : AF_INET;
    SOCKET s = socket(af, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return -1;
    u_long nb = 1;
    (void)ioctlsocket(s, FIONBIO, &nb);

    if (af == AF_INET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        memcpy(&sa.sin_addr, iface->addr.address, 4);
        if (bind(s, (struct sockaddr *)&sa, (int)sizeof sa) != 0) { closesocket(s); return -1; }
        if (actual_port) {
            int len = (int)sizeof sa;
            if (getsockname(s, (struct sockaddr *)&sa, &len) != 0) { closesocket(s); return -1; }
            *actual_port = ntohs(sa.sin_port);
        }
    } else {
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof sa6);
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(port);
        memcpy(&sa6.sin6_addr, iface->addr.address, 16);
        if (bind(s, (struct sockaddr *)&sa6, (int)sizeof sa6) != 0) { closesocket(s); return -1; }
        if (actual_port) {
            int len = (int)sizeof sa6;
            if (getsockname(s, (struct sockaddr *)&sa6, &len) != 0) { closesocket(s); return -1; }
            *actual_port = ntohs(sa6.sin6_port);
        }
    }
    if (s > (SOCKET)0x7fffffffu) {
        closesocket(s);
        return -1;
    }
    return (int)s;
}

int vlink_phys_has_lan_ipv4(void) {
    vlink_phys_iface ifs[VLINK_PHYS_MAX_IFACES];
    int n = vlink_phys_enumerate(ifs, VLINK_PHYS_MAX_IFACES, 0);
    for (int i = 0; i < n; ++i) {
        if (ifs[i].kind == VLINK_IF_CELLULAR || ifs[i].addr.family != VLINK_IPV4) continue;
        uint32_t ip = ((uint32_t)ifs[i].addr.address[0] << 24) |
                      ((uint32_t)ifs[i].addr.address[1] << 16) |
                      ((uint32_t)ifs[i].addr.address[2] << 8)  |
                      (uint32_t)ifs[i].addr.address[3];
        if ((ip >> 24) == 10u || (ip >> 20) == 0xac1u || (ip >> 16) == 0xc0a8u) return 1;
    }
    return 0;
}

int vlink_phys_is_vpn_active(void) {
    IP_ADAPTER_ADDRESSES *head = win_fetch_adapters();
    if (!head) return 0;
    int found = 0;
    for (IP_ADAPTER_ADDRESSES *a = head; a && !found; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        char friendly[512], desc[512];
        win_wide_to_utf8(a->FriendlyName, friendly, sizeof friendly);
        win_wide_to_utf8(a->Description, desc, sizeof desc);
        /* Exclude Windows built-in Teredo/6to4/ISATAP/IP-HTTPS/PPPoE tunnels from VPN detection */
        if (win_is_system_tunnel(friendly) || win_is_system_tunnel(desc)) continue;
        if (a->IfType != IF_TYPE_TUNNEL && !win_is_vpn_desc(friendly) && !win_is_vpn_desc(desc)) continue;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->DadState != IpDadStatePreferred) continue;
            int fam = u->Address.lpSockaddr->sa_family;
            if (fam == AF_INET) {
                const struct sockaddr_in *sa = (const struct sockaddr_in *)u->Address.lpSockaddr;
                uint32_t ip = ntohl(sa->sin_addr.s_addr);
                if (ip != 0 && (ip >> 24) != 127u && (ip >> 16) != 0xa9feu) { found = 1; break; }
            } else if (fam == AF_INET6) {
                const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)u->Address.lpSockaddr;
                if (win_is_global_v6(sa6->sin6_addr.s6_addr)) { found = 1; break; }
            }
        }
    }
    free(head);
    return found;
}
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

static int has_prefix(const char *s, const char *p) {
    return s && strncmp(s, p, strlen(p)) == 0;
}

int vlink_phys_is_virtual_name(const char *name) {
    if (!name || !*name) return 1;
    static const char *const kSkip[] = {
        "lo", "utun", "tun", "tap", "wg", "tailscale", "ts",
        "awdl", "llw", "anpi", "ap", "docker", "br-", "veth",
        "virbr", "vmnet", "vboxnet", "zt", "gif", "stf", "ipsec", "ppp"
    };
    for (size_t i = 0; i < sizeof(kSkip) / sizeof(kSkip[0]); ++i) {
        if (has_prefix(name, kSkip[i])) return 1;
    }
    return 0;
}

int vlink_phys_classify_name(const char *name) {
    if (!name || !*name) return VLINK_IF_UNKNOWN;
    if (has_prefix(name, "bridge")) return VLINK_IF_THUNDERBOLT;
    if (has_prefix(name, "usb") || has_prefix(name, "rndis") || has_prefix(name, "ncm"))
        return VLINK_IF_USB_NIC;
    if (has_prefix(name, "pdp_ip") || has_prefix(name, "rmnet") || has_prefix(name, "ccmni") ||
        has_prefix(name, "wwan"))
        return VLINK_IF_CELLULAR;
    if (has_prefix(name, "wl") || has_prefix(name, "wi"))
        return VLINK_IF_WIFI;
    if (has_prefix(name, "en") || has_prefix(name, "eth"))
        return VLINK_IF_ETHERNET;
    return VLINK_IF_UNKNOWN;
}

static int is_global_v6(const uint8_t a[16]) {
    if ((a[0] & 0xe0u) != 0x20u) return 0; /* Strictly require IANA global unicast 2000::/3 */
    if (a[0] == 0x20u && a[1] == 0x01u && a[2] == 0x0du && a[3] == 0xb8u) return 0; /* 2001:db8::/32 doc */
    if (a[0] == 0x20u && a[1] == 0x01u && a[2] == 0x00u && a[3] == 0x00u) return 0; /* 2001::/32 Teredo */
    if (a[0] == 0x20u && a[1] == 0x02u) return 0;                                   /* 2002::/16 6to4 */
    return 1;
}

int vlink_phys_enumerate(vlink_phys_iface *out, int cap, int include_ipv6) {
    if (!out || cap <= 0) return 0;
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0 || !ifas) return 0;

    int count = 0;
    for (struct ifaddrs *ifa = ifas; ifa && count < cap; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || !ifa->ifa_name) continue;
        if (!(ifa->ifa_flags & IFF_UP) || !(ifa->ifa_flags & IFF_RUNNING) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
        if (vlink_phys_is_virtual_name(ifa->ifa_name)) continue;

        int fam = ifa->ifa_addr->sa_family;
        vlink_endpoint ep;
        memset(&ep, 0, sizeof ep);

        if (fam == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            const uint8_t *b = (const uint8_t *)&sin->sin_addr;
            /* Skip 127.0.0.0/8, 0.0.0.0, and 169.254.0.0/16 link-local */
            if (b[0] == 0 || b[0] == 127 || (b[0] == 169 && b[1] == 254)) continue;
            ep.family = VLINK_IPV4;
            memcpy(ep.address, b, 4);
            if (vlink_endpoint_is_fake_ip(&ep)) continue;
        } else if (fam == AF_INET6 && include_ipv6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            if (!is_global_v6(sin6->sin6_addr.s6_addr)) continue;
            ep.family = VLINK_IPV6;
            memcpy(ep.address, sin6->sin6_addr.s6_addr, 16);
            if (vlink_endpoint_is_fake_ip(&ep)) continue;
        } else {
            continue;
        }

        /* Deduplicate identical (name, family, address) */
        int dup = 0;
        for (int i = 0; i < count; ++i) {
            if (out[i].addr.family == ep.family &&
                strcmp(out[i].name, ifa->ifa_name) == 0 &&
                memcmp(out[i].addr.address, ep.address, ep.family == VLINK_IPV4 ? 4 : 16) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;

        memset(&out[count], 0, sizeof out[count]);
        snprintf(out[count].name, sizeof out[count].name, "%s", ifa->ifa_name);
        out[count].kind = vlink_phys_classify_name(ifa->ifa_name);
        out[count].addr = ep;
        count++;
    }

    freeifaddrs(ifas);
    return count;
}

int vlink_phys_bind_udp(const vlink_phys_iface *iface, uint16_t port, uint16_t *actual_port) {
    if (!iface) return -1;
    if (iface->addr.family != VLINK_IPV4 && iface->addr.family != VLINK_IPV6) return -1;
    int af = (iface->addr.family == VLINK_IPV6) ? AF_INET6 : AF_INET;
    int fd = socket(af, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);

    /* Bypass VPN/TUN default route when binding a named non-loopback physical interface. */
    if (iface->name[0] && strncmp(iface->name, "lo", 2) != 0) {
#if defined(__APPLE__)
        unsigned int ifidx = if_nametoindex(iface->name);
        if (ifidx > 0) {
            if (af == AF_INET)
                (void)setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifidx, (socklen_t)sizeof ifidx);
            else
                (void)setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &ifidx, (socklen_t)sizeof ifidx);
        }
#elif defined(__linux__)
        (void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface->name, (socklen_t)strlen(iface->name));
#endif
    }

    if (af == AF_INET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        memcpy(&sa.sin_addr, iface->addr.address, 4);
        if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
            close(fd);
            return -1;
        }
        if (actual_port) {
            socklen_t len = sizeof sa;
            if (getsockname(fd, (struct sockaddr *)&sa, &len) != 0) {
                close(fd);
                return -1;
            }
            *actual_port = ntohs(sa.sin_port);
        }
    } else {
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof sa6);
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(port);
        memcpy(&sa6.sin6_addr, iface->addr.address, 16);
        if (bind(fd, (struct sockaddr *)&sa6, sizeof sa6) != 0) {
            close(fd);
            return -1;
        }
        if (actual_port) {
            socklen_t len = sizeof sa6;
            if (getsockname(fd, (struct sockaddr *)&sa6, &len) != 0) {
                close(fd);
                return -1;
            }
            *actual_port = ntohs(sa6.sin6_port);
        }
    }
    return fd;
}

int vlink_phys_has_lan_ipv4(void) {
    vlink_phys_iface ifs[VLINK_PHYS_MAX_IFACES];
    int n = vlink_phys_enumerate(ifs, VLINK_PHYS_MAX_IFACES, 0);
    for (int i = 0; i < n; ++i) {
        if (ifs[i].kind == VLINK_IF_CELLULAR) continue; /* Exclude cellular 10.x CGNAT */
        if (ifs[i].addr.family != VLINK_IPV4) continue;
        uint32_t ip = ((uint32_t)ifs[i].addr.address[0] << 24) |
                      ((uint32_t)ifs[i].addr.address[1] << 16) |
                      ((uint32_t)ifs[i].addr.address[2] << 8)  |
                      (uint32_t)ifs[i].addr.address[3];
        if ((ip >> 24) == 10u || (ip >> 20) == 0xac1u || (ip >> 16) == 0xc0a8u) return 1;
    }
    return 0;
}

int vlink_phys_is_vpn_active(void) {
    struct ifaddrs *head = NULL;
    if (getifaddrs(&head) != 0 || !head) return 0;
    int found = 0;
    for (struct ifaddrs *it = head; it; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr) continue;
        if (!(it->ifa_flags & IFF_UP) || !(it->ifa_flags & IFF_RUNNING)) continue;
        if (it->ifa_flags & IFF_LOOPBACK) continue;
        int fam = it->ifa_addr->sa_family;
        if (fam == AF_INET) {
            /* Any assigned IPv4 on a tunnel adapter indicates an active VPN overlay */
        } else if (fam == AF_INET6) {
            /* Exclude macOS default link-local fe80:: system utun interfaces! */
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)it->ifa_addr;
            if (!is_global_v6(s6->sin6_addr.s6_addr)) continue;
        } else {
            continue;
        }
        if (strncmp(it->ifa_name, "utun", 4) == 0 ||
            strncmp(it->ifa_name, "tun", 3) == 0 ||
            strncmp(it->ifa_name, "wg", 2) == 0 ||
            strncmp(it->ifa_name, "ipsec", 5) == 0 ||
            strncmp(it->ifa_name, "ppp", 3) == 0 ||
            strncmp(it->ifa_name, "tailscale", 9) == 0) {
            found = 1;
            break;
        }
    }
    freeifaddrs(head);
    return found;
}
#endif
