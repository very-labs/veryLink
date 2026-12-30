#define _POSIX_C_SOURCE 200809L
#include "include/VeryPassBridge.h"
#include "identity/pairing.h"
#include <vlink/directory.h>
#include <vlink/named.h>
#include <vlink/service.h>
#include <vlink_relay/endpoint_probe.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif

static void erase(void *data, size_t n) {
    volatile unsigned char *p = data;
    while (n--) *p++ = 0;
}

static int valid_hostname_chars(const char *host, size_t len);
int vp_internal_resolve_host(const char *host, char out_ip[INET6_ADDRSTRLEN]);

int vp_validate(const char *host, uint16_t port, const char *gateway,
                const char *service, const char *ticket, const char *pair) {
    struct in_addr addr4;
    struct in6_addr addr6;
    char canonical[INET6_ADDRSTRLEN];
    if (!host || !*host || !port) return VP_INVALID;
    size_t hlen = strnlen(host, 254);
    if (hlen == 0 || hlen > 253) return VP_INVALID;

    int is_ipv4 = 0;
    if (inet_pton(AF_INET, host, &addr4) == 1) {
        uint32_t h4 = ntohl(addr4.s_addr);
        if ((h4 >> 24) == 0 || (h4 >> 28) == 14 || h4 == 0xffffffffu) return VP_INVALID;
        if (!inet_ntop(AF_INET, &addr4, canonical, sizeof canonical) || strcmp(host, canonical) != 0)
            return VP_INVALID;
        is_ipv4 = 1;
    } else if (inet_pton(AF_INET6, host, &addr6) == 1) {
        /* Valid IPv6 literal */
    } else if (!valid_hostname_chars(host, hlen)) {
        return VP_INVALID;
    }

    if (!vlink_service_key_valid(gateway) ||
        !vlink_service_name_valid(service) || !vlink_service_key_valid(ticket) ||
        !pair || strnlen(pair, 800) == 800) return VP_INVALID;

    vlink_pairing p = {0};
    char encoded[800];
    int rc = VP_INVALID;
    /* Accept only the canonical PT2 emitted by vlinkd, not alternate padding. */
    if (!vlink_pairing_decode(pair, &p) && !p.is_v6 && p.naddrs == 1 &&
        !vlink_pairing_encode(&p, encoded, sizeof encoded) && !strcmp(pair, encoded) &&
        memcmp(p.secret, (uint8_t[32]){0}, sizeof p.secret)) {
        /* PT2's port is a UDP hint. Only the outer TCP port is used.
         * Security pins gateway_id == PT2 public key + 32B one-time Noise PSK.
         * Enforce exact IPv4 match only when dialing a literal LAN IPv4 directly;
         * tunnel/mDNS hostnames (reg.vlink, nas.local) resolve via vp_internal_resolve_host. */
        vlink_peer peer = {0};
        char id[65];
        memcpy(peer.pub, p.pub, sizeof peer.pub);
        int id_bad = vlink_peer_device_id(&peer, id) || strcmp(gateway, id);
        int addr_bad = is_ipv4 && (p.addrs[0] != ntohl(addr4.s_addr));
        rc = (id_bad || addr_bad) ? VP_MISMATCH : VP_OK;
    }
    erase(encoded, sizeof encoded);
    erase(&p, sizeof p);
    return rc;
}

/* SDK v1 would regenerate a malformed identity. Reject an incomplete store
 * before opening it rather than silently replacing the user's device key. */
static int identity_valid(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    int ok = fgets(line, sizeof line, f) && !strcmp(line, "vlink-identity/1\n") &&
             fgets(line, sizeof line, f) && !strncmp(line, "name=", 5) &&
             fgets(line, sizeof line, f) && !strncmp(line, "secret=", 7) &&
             strlen(line) == 72 && line[71] == '\n' && fgetc(f) == EOF && !ferror(f);
    if (ok) {
        line[71] = 0;
        ok = vlink_service_key_valid(line + 7);
    }
    erase(line, sizeof line);
    fclose(f);
    return ok;
}

static int private_home(const char *home) {
    struct stat st;
    char path[528];
    size_t len = strnlen(home, 512);
    if (len == 512) return 0;
    /* A trailing slash would otherwise make lstat follow the final symlink. */
    while (len > 1 && home[len - 1] == '/') --len;
    memcpy(path, home, len);
    path[len] = 0;
    if (lstat(path, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0700) return 0;
    const char *files[] = {"identity", "peers"};
    int has_identity = 0;
    for (int i = 0; i < 2; ++i) {
        snprintf(path, sizeof path, "%s/%s", home, files[i]);
        if (lstat(path, &st)) {
            if (errno != ENOENT) return 0;
            continue;
        }
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid() ||
            (st.st_mode & 077)) return 0;
        if (!i) has_identity = identity_valid(path);
        if (!has_identity) return 0;
    }
    return 1;
}

int vp_enrolled_home(const char *home) {
    if (!home || !private_home(home)) return 0;
    char path[528];
    snprintf(path, sizeof path, "%s/peers", home);
    return access(path, R_OK) == 0;
}

static int now_ms(uint64_t *out) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    uint64_t ms = (uint64_t)t.tv_nsec / 1000000;
    if ((uint64_t)t.tv_sec > (UINT64_MAX - ms) / 1000) return 0;
    *out = (uint64_t)t.tv_sec * 1000 + ms;
    return 1;
}

static int map_error(vlink_result rc) {
    switch (rc) {
    case VLINK_E_IDENTITY: return VP_MISMATCH;
    case VLINK_E_NOT_PAIRED: return VP_STORAGE;
    case VLINK_E_REJECTED: return VP_DENIED;
    case VLINK_E_INVALID_ARGUMENT: return VP_INVALID;
    default: return VP_CONNECTION;
    }
}

static int exchange(vlink_node *node, vlink_directory *dir, vlink_directory_op op,
                    const char *service, const char *ticket, vlink_directory_status *status) {
    vlink_directory_command cmd = {.op = op, .service = service, .ticket = ticket};
    uint64_t now;
    if (!now_ms(&now) || now > UINT64_MAX - 4000) return VP_CONNECTION;
    vlink_result rc = vlink_directory_submit(dir, &cmd, now, 4000);
    if (rc) return map_error(rc);
    vlink_directory_reply reply;
    for (;;) {
        if (vlink_poll(node, 10) < 0 || !now_ms(&now)) return VP_CONNECTION;
        rc = vlink_directory_step_typed(dir, now, &reply);
        if (rc == VLINK_E_WOULD_BLOCK) continue;
        if (rc) return map_error(rc);
        *status = reply.status;
        return VP_OK;
    }
}

static int redeem(vlink_node *node, vlink_directory *dir, const char *service, const char *ticket) {
    vlink_directory_status status;
    int rc = exchange(node, dir, VLINK_DIR_STATUS, service, NULL, &status);
    if (rc) return rc;
    if (status == VLINK_DIR_OK) {
        /* Admins and publishers can inspect a service without a consumer grant.
         * vlinkd checks grants before allocating a route or returning BUSY. */
        rc = exchange(node, dir, VLINK_DIR_RESOLVE, service, NULL, &status);
        if (rc) return rc;
        if (status == VLINK_DIR_OK || status == VLINK_DIR_BUSY) return VP_ALREADY_AUTHORIZED;
    }
    if (status != VLINK_DIR_DENIED) return VP_CONNECTION;
    rc = exchange(node, dir, VLINK_DIR_ENROLL, service, ticket, &status);
    if (rc) return rc;
    if (status != VLINK_DIR_OK) return VP_DENIED;
    /* Once ENROLL succeeds, a later failure is not a reason to re-enroll. */
    if (exchange(node, dir, VLINK_DIR_STATUS, service, NULL, &status) || status != VLINK_DIR_OK ||
        exchange(node, dir, VLINK_DIR_RESOLVE, service, NULL, &status) || status != VLINK_DIR_OK)
        return VP_ENROLLED_UNAVAILABLE;
    return VP_OK;
}

static int connect_gateway(vlink_node *node, const char *host, uint16_t port, const char *gateway,
                           const char *service, const char *ticket, const char *pair) {
    vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
    dial.host = host;
    dial.tcp_port = port;
    dial.transport = VLINK_TRANSPORT_TCP;
    dial.timeout_ms = 5000;
    uint64_t now;
    if (!now_ms(&now) || now > UINT64_MAX - dial.timeout_ms) return VP_CONNECTION;
    const uint64_t until = now + dial.timeout_ms;
    vlink_peer peer;
    vlink_session *s = NULL;
    vlink_result result = vlink_node_peer(node, gateway, &peer);
    if (result == VLINK_OK) {
        result = vlink_dial_peer(node, gateway, &dial, &s);
    } else if (result == VLINK_E_NOT_FOUND) {
        dial.pairing_text = pair;
        result = vlink_dial(node, &dial, &s);
    } else return VP_STORAGE;
    if (result) return map_error(result);
    if (vlink_session_retain(s)) return VP_CONNECTION;
    int rc = VP_CONNECTION;
    while (vlink_session_get_state(s) == VLINK_CONNECTING) {
        if (!now_ms(&now) || now >= until || vlink_poll(node, 10) < 0) goto done;
    }
    if (vlink_session_get_state(s) == VLINK_OPEN) {
        /* The directory verifies the paired session key here and at each step. */
        vlink_directory *dir = NULL;
        result = vlink_directory_open(s, gateway, &dir);
        rc = result ? map_error(result) : redeem(node, dir, service, ticket);
        vlink_directory_close(dir);
    }
done:
    vlink_session_close(s);
    vlink_session_release(s);
    return rc;
}

static pthread_mutex_t g_vp_lock = PTHREAD_MUTEX_INITIALIZER;

static int allowed_admin_verb(const char *cmd) {
    if (!strcmp(cmd, "DIRECT")) return 1;
    static const char *const kVerbs[] = {
        "LIST ", "STATUS ", "GRANTS ", "INVITE ", "CANCEL ", "REVOKE ", "REVOKE_DEVICE ",
        "PAUSE ", "RESUME ", "RELAYS ", "PUNCH ", "SHORTCODE ", "CLAIM_CODE ", "SUMMARY ", "GRANTS_ALL ", "ROLE_SET ", "ROLE_GET ",
        "SDK_REGISTER ", "SDK_HANDOFF "
    };
    for (size_t i = 0; i < sizeof(kVerbs) / sizeof(kVerbs[0]); ++i) {
        if (strncmp(cmd, kVerbs[i], strlen(kVerbs[i])) == 0) return 1;
    }
    return 0;
}

int vp_enroll(const char *home, const char *host, uint16_t port, const char *gateway,
              const char *service, const char *ticket, const char *pair, char device[65]) {
    if (!device) return VP_INVALID;
    device[0] = 0;
    if (!home || !*home) return VP_INVALID;
    int rc = vp_validate(host, port, gateway, service, ticket, pair);
    if (rc) return rc;
    char resolved_ip[INET6_ADDRSTRLEN] = {0};
    int rstat = vp_internal_resolve_host(host, resolved_ip);
    if (rstat < 0) return VP_INVALID;
    if (rstat == 0) return VP_CONNECTION;
    if (pthread_mutex_lock(&g_vp_lock)) return VP_STORAGE;
    rc = VP_STORAGE;
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = home;
    options.config.identity_name = "veryPass";
    options.config.bind_addr = "127.0.0.1"; /* No inbound LAN UDP listener. */
    vlink_node *node = NULL;
    if (private_home(home) && !vlink_open(&options, &node)) {
        rc = connect_gateway(node, resolved_ip, port, gateway, service, ticket, pair);
        if (rc == VP_OK || rc == VP_ALREADY_AUTHORIZED || rc == VP_ENROLLED_UNAVAILABLE)
            memcpy(device, vlink_node_public_key(node), 65);
        vlink_node_close(node);
    }
    pthread_mutex_unlock(&g_vp_lock);
    return rc;
}

static int valid_hostname_chars(const char *host, size_t len) {
    if (len == 0 || len > 253 || host[0] == '.' || host[0] == '-' || host[len - 1] == '.' || host[len - 1] == '-')
        return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)host[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return 0;
        if (c == '.' && i > 0 && (host[i - 1] == '.' || host[i - 1] == '-')) return 0;
        if (c == '-' && i > 0 && host[i - 1] == '.') return 0;
    }
    return 1;
}

/* Shared internal helper (also used by forwarder.c): validate & resolve any IPv4/IPv6 or hostname.
 * Returns: 1 = resolved OK, 0 = DNS resolution failed (VP_CONNECTION), -1 = syntax error (VP_INVALID).
 * Security relies on Noise XXpsk3 pinning of the 64-hex gateway public key, not hardcoded TLDs. */
int vp_internal_resolve_host(const char *host, char out_ip[INET6_ADDRSTRLEN]) {
    struct in_addr addr4;
    struct in6_addr addr6;
    char canonical[INET6_ADDRSTRLEN] = {0};
    if (!host || !*host || !out_ip) return -1;
    size_t len = strnlen(host, 254);
    if (len == 0 || len > 253) return -1;
    if (inet_pton(AF_INET, host, &addr4) == 1) {
        uint32_t h4 = ntohl(addr4.s_addr);
        /* Reject 0.0.0.0/8, multicast 224.0.0.0/4, and broadcast 255.255.255.255 */
        if ((h4 >> 24) == 0 || (h4 >> 28) == 14 || h4 == 0xffffffffu) return -1;
        if (!inet_ntop(AF_INET, &addr4, canonical, sizeof canonical) || strcmp(host, canonical) != 0)
            return -1;
        memcpy(out_ip, canonical, strlen(canonical) + 1);
        return 1;
    }
    if (inet_pton(AF_INET6, host, &addr6) == 1) {
        if (IN6_IS_ADDR_UNSPECIFIED(&addr6) || IN6_IS_ADDR_MULTICAST(&addr6)) return -1;
        if (!inet_ntop(AF_INET6, &addr6, canonical, sizeof canonical)) return -1;
        memcpy(out_ip, canonical, strlen(canonical) + 1);
        return 1;
    }
    /* Support bracketed IPv6 literals "[240e:...]" cleanly */
    if (len >= 4 && host[0] == '[' && host[len - 1] == ']' && len - 2 < INET6_ADDRSTRLEN) {
        char unb[INET6_ADDRSTRLEN];
        memcpy(unb, host + 1, len - 2);
        unb[len - 2] = '\0';
        if (inet_pton(AF_INET6, unb, &addr6) == 1) {
            if (IN6_IS_ADDR_UNSPECIFIED(&addr6) || IN6_IS_ADDR_MULTICAST(&addr6)) return -1;
            if (!inet_ntop(AF_INET6, &addr6, canonical, sizeof canonical)) return -1;
            memcpy(out_ip, canonical, strlen(canonical) + 1);
            return 1;
        }
        return -1;
    }
    if (!valid_hostname_chars(host, len)) return -1;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return 0;
    int ok = 0;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        if (it->ai_family == AF_INET && it->ai_addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ai_addr;
            uint32_t h4 = ntohl(sin->sin_addr.s_addr);
            if ((h4 >> 24) == 0 || (h4 >> 28) == 14 || h4 == 0xffffffffu) continue;
            if (inet_ntop(AF_INET, &sin->sin_addr, out_ip, INET6_ADDRSTRLEN) != NULL) { ok = 1; break; }
        } else if (it->ai_family == AF_INET6 && it->ai_addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)it->ai_addr;
            if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr) || IN6_IS_ADDR_MULTICAST(&sin6->sin6_addr)) continue;
            if (inet_ntop(AF_INET6, &sin6->sin6_addr, out_ip, INET6_ADDRSTRLEN) != NULL) { ok = 1; break; }
        }
    }
    freeaddrinfo(res);
    return ok;
}

static int resolve_admin_host(const char *host, char out_ip[INET6_ADDRSTRLEN]) {
    return vp_internal_resolve_host(host, out_ip);
}

int vp_admin_command(const char *home, const char *host, uint16_t port,
                     const char *gateway, const char *command_line,
                     char *reply_buf, unsigned long reply_cap) {
    if (!reply_buf || reply_cap < 8) return VP_INVALID;
    reply_buf[0] = 0;
    char resolved_ip[INET6_ADDRSTRLEN];
    if (!home || !*home || !port ||
        !gateway || !vlink_service_key_valid(gateway) ||
        !command_line || !*command_line || strnlen(command_line, 513) > 512 ||
        !allowed_admin_verb(command_line)) {
        return VP_INVALID;
    }
    int rres = resolve_admin_host(host, resolved_ip);
    if (rres < 0) return VP_INVALID;
    if (rres == 0) return VP_CONNECTION;
    for (const unsigned char *p = (const unsigned char *)command_line; *p; ++p) {
        if (*p < 32 || *p > 126) return VP_INVALID;
    }
    if (pthread_mutex_lock(&g_vp_lock)) return VP_STORAGE;
    int rc = VP_STORAGE;
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = home;
    options.config.bind_addr = "::";
    options.disable_udp = 1;
    vlink_node *node = NULL;
    if (vp_enrolled_home(home) &&
        (!vlink_open(&options, &node) ||
         ((options.config.bind_addr = "127.0.0.1"), !vlink_open(&options, &node)))) {
        rc = VP_CONNECTION;
        vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
        dial.transport = VLINK_TRANSPORT_TCP;
        dial.host = resolved_ip;
        dial.tcp_port = port;
        dial.timeout_ms = 10000;
        vlink_session *session = NULL;
        vlink_result vrc = vlink_dial_peer(node, gateway, &dial, &session);
        if (!vrc) {
            if (vlink_session_retain(session) != 0) {
                vlink_session_close(session);
            } else {
                uint64_t now = 0, until = 0;
                if (now_ms(&now) && now <= UINT64_MAX - dial.timeout_ms) {
                    until = now + dial.timeout_ms;
                    while (vlink_session_get_state(session) == VLINK_CONNECTING && now_ms(&now) && now < until) {
                        if (vlink_poll(node, 10) < 0) break;
                    }
                    vlink_directory *dir = NULL;
                    if (vlink_session_get_state(session) == VLINK_OPEN) {
                        vrc = vlink_directory_open(session, gateway, &dir);
                        if (vrc) {
                            rc = map_error(vrc);
                        } else {
                            if (now_ms(&now) && now <= UINT64_MAX - 10000) {
                                vrc = vlink_directory_request(dir, command_line, now, 10000);
                                if (vrc) {
                                    rc = map_error(vrc);
                                } else {
                                    char raw[1024];
                                    for (;;) {
                                        if (!now_ms(&now)) { rc = VP_CONNECTION; break; }
                                        vrc = vlink_directory_step(dir, now, raw);
                                        if (vrc == VLINK_OK) {
                                            size_t len = strlen(raw);
                                            if (len + 1 > (size_t)reply_cap) {
                                                rc = VP_INVALID;
                                            } else {
                                                memcpy(reply_buf, raw, len + 1);
                                                rc = VP_OK;
                                            }
                                            break;
                                        }
                                        if (vrc != VLINK_E_WOULD_BLOCK || vlink_poll(node, 5) < 0) {
                                            rc = map_error(vrc);
                                            break;
                                        }
                                    }
                                    erase(raw, sizeof raw);
                                }
                            }
                            vlink_directory_close(dir);
                        }
                    }
                }
                vlink_session_close(session);
                vlink_session_release(session);
            }
        } else {
            rc = map_error(vrc);
        }
        vlink_node_close(node);
    }
    pthread_mutex_unlock(&g_vp_lock);
    return rc;
}

int vp_admin_command_via_relay(const char *home, const char *relay_host, uint16_t relay_port,
                               const char *relay_id, const char *gateway, const char *entry_route,
                               const char *command, char *reply_buf, unsigned long reply_cap) {
    if (!reply_buf || reply_cap < 8) return VP_INVALID;
    reply_buf[0] = '\0';
    if (!home || !*home || !relay_host || !relay_port || !relay_id || !vlink_service_key_valid(relay_id) ||
        !gateway || !vlink_service_key_valid(gateway) || !strcmp(relay_id, gateway) ||
        !entry_route || !vlink_service_name_valid(entry_route) ||
        !command || !*command || strnlen(command, 513) > 512 || !allowed_admin_verb(command)) return VP_INVALID;
    for (const char *p = command; *p; ++p)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p >= 0x7f) return VP_INVALID;
    char resolved_ip[INET6_ADDRSTRLEN];
    int rstat = resolve_admin_host(relay_host, resolved_ip);
    if (rstat < 0) return VP_INVALID;
    if (rstat == 0) return VP_CONNECTION;
    if (pthread_mutex_lock(&g_vp_lock)) return VP_STORAGE;
    int rc = VP_STORAGE;
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = home;
    options.config.bind_addr = "::";
    options.disable_udp = 1;
    vlink_node *node = NULL;
    uint64_t now = 0;
    if (vp_enrolled_home(home) && now_ms(&now) && now <= UINT64_MAX - 10000u &&
        (!vlink_open(&options, &node) ||
         ((options.config.bind_addr = "127.0.0.1"), !vlink_open(&options, &node)))) {
        rc = VP_CONNECTION;
        vlink_named *named = NULL;
        vlink_result vrc = vlink_named_start_session(node, VLINK_NAMED_DIAL, resolved_ip, relay_port,
                                                     relay_id, gateway, entry_route, now, &named);
        if (vrc == VLINK_OK && named) {
            uint64_t until = now + 10000u;
            vlink_session *session = NULL;
            while (now_ms(&now) && now < until) {
                if (vlink_poll(node, 10) < 0) { vrc = VLINK_E_IO; break; }
                vrc = vlink_named_step(named, now);
                if (vrc != VLINK_OK) break;
                session = vlink_named_session(named);
                if (session && vlink_session_get_state(session) == VLINK_OPEN) break;
            }
            if (vrc != VLINK_OK) {
                rc = map_error(vrc);
            } else if (session && vlink_session_get_state(session) == VLINK_OPEN) {
                vlink_directory *dir = NULL;
                vrc = vlink_directory_open(session, gateway, &dir);
                if (vrc) {
                    rc = map_error(vrc);
                } else {
                    if (now_ms(&now) && now <= UINT64_MAX - 10000u) {
                        vrc = vlink_directory_request(dir, command, now, 10000u);
                        if (vrc) {
                            rc = map_error(vrc);
                        } else {
                            char raw[1024];
                            for (;;) {
                                if (!now_ms(&now)) { rc = VP_CONNECTION; break; }
                                vlink_result nrc = vlink_named_step(named, now);
                                if (nrc != VLINK_OK) { rc = map_error(nrc); break; }
                                vrc = vlink_directory_step(dir, now, raw);
                                if (vrc == VLINK_OK) {
                                    size_t len = strlen(raw);
                                    if (len + 1 > (size_t)reply_cap) rc = VP_INVALID;
                                    else { memcpy(reply_buf, raw, len + 1); rc = VP_OK; }
                                    break;
                                }
                                if (vrc != VLINK_E_WOULD_BLOCK || vlink_poll(node, 5) < 0) {
                                    rc = map_error(vrc);
                                    break;
                                }
                            }
                            erase(raw, sizeof raw);
                        }
                    }
                    vlink_directory_close(dir);
                }
            }
            vlink_named_close(named);
        } else if (vrc != VLINK_OK) {
            rc = map_error(vrc);
        }
        vlink_node_close(node);
    }
    pthread_mutex_unlock(&g_vp_lock);
    return rc;
}

int vp_admin_batch(const char *home, const char *host, uint16_t port,
                   const char *gateway, const char *commands_nl, int stop_on_end,
                   char *reply_buf, unsigned long reply_cap) {
    if (!reply_buf || reply_cap < 16) return VP_INVALID;
    reply_buf[0] = 0;
    char resolved_ip[INET6_ADDRSTRLEN];
    if (!home || !*home || !port ||
        !gateway || !vlink_service_key_valid(gateway) ||
        !commands_nl || !*commands_nl) {
        return VP_INVALID;
    }
    int rres = resolve_admin_host(host, resolved_ip);
    if (rres < 0) return VP_INVALID;
    if (rres == 0) return VP_CONNECTION;
    /* Pre-validate every command line before locking or dialing */
    const char *scan = commands_nl;
    int cmd_count = 0;
    while (*scan) {
        const char *nl = strchr(scan, '\n');
        size_t len = nl ? (size_t)(nl - scan) : strlen(scan);
        if (len == 0 || len > 512) return VP_INVALID;
        char tmp[513];
        memcpy(tmp, scan, len);
        tmp[len] = '\0';
        if (!allowed_admin_verb(tmp)) return VP_INVALID;
        for (size_t i = 0; i < len; ++i) {
            unsigned char c = (unsigned char)tmp[i];
            if (c < 32 || c > 126) return VP_INVALID;
        }
        cmd_count++;
        if (cmd_count > 128) return VP_INVALID;
        if (!nl) break;
        scan = nl + 1;
    }
    if (cmd_count == 0) return VP_INVALID;

    if (pthread_mutex_lock(&g_vp_lock)) return VP_STORAGE;
    int rc = VP_STORAGE;
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = home;
    options.config.bind_addr = "::";
    options.disable_udp = 1;
    vlink_node *node = NULL;
    if (vp_enrolled_home(home) &&
        (!vlink_open(&options, &node) ||
         ((options.config.bind_addr = "127.0.0.1"), !vlink_open(&options, &node)))) {
        rc = VP_CONNECTION;
        vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
        dial.transport = VLINK_TRANSPORT_TCP;
        dial.host = resolved_ip;
        dial.tcp_port = port;
        dial.timeout_ms = 10000;
        vlink_session *session = NULL;
        vlink_result vrc = vlink_dial_peer(node, gateway, &dial, &session);
        if (!vrc) {
            if (vlink_session_retain(session) != 0) {
                vlink_session_close(session);
            } else {
                uint64_t now = 0, until = 0;
                if (now_ms(&now) && now <= UINT64_MAX - dial.timeout_ms) {
                    until = now + dial.timeout_ms;
                    while (vlink_session_get_state(session) == VLINK_CONNECTING && now_ms(&now) && now < until) {
                        if (vlink_poll(node, 10) < 0) break;
                    }
                    vlink_directory *dir = NULL;
                    if (vlink_session_get_state(session) == VLINK_OPEN) {
                        vrc = vlink_directory_open(session, gateway, &dir);
                        if (vrc) {
                            rc = map_error(vrc);
                        } else {
                            size_t used = 0;
                            rc = VP_OK;
                            uint64_t batch_deadline = (now <= UINT64_MAX - 30000u) ? (now + 30000u) : UINT64_MAX;
                            const char *cur = commands_nl;
                            char raw[1024];
                            while (*cur && rc == VP_OK) {
                                const char *nl = strchr(cur, '\n');
                                size_t len = nl ? (size_t)(nl - cur) : strlen(cur);
                                char cmd[513];
                                memcpy(cmd, cur, len);
                                cmd[len] = '\0';
                                if (!now_ms(&now) || now >= batch_deadline || now > UINT64_MAX - 10000) {
                                    rc = VP_CONNECTION;
                                    break;
                                }
                                vrc = vlink_directory_request(dir, cmd, now, 10000);
                                if (vrc) { rc = map_error(vrc); break; }
                                for (;;) {
                                    if (!now_ms(&now) || now >= batch_deadline) { rc = VP_CONNECTION; break; }
                                    vrc = vlink_directory_step(dir, now, raw);
                                    if (vrc == VLINK_OK) {
                                        size_t rlen = strlen(raw);
                                        if (used + rlen + 2 > (size_t)reply_cap) {
                                            rc = VP_INVALID;
                                        } else {
                                            if (used > 0) reply_buf[used++] = '\n';
                                            memcpy(reply_buf + used, raw, rlen);
                                            used += rlen;
                                            reply_buf[used] = '\0';
                                        }
                                        break;
                                    }
                                    if (vrc != VLINK_E_WOULD_BLOCK || vlink_poll(node, 5) < 0) {
                                        rc = map_error(vrc);
                                        break;
                                    }
                                }
                                if (rc == VP_OK && stop_on_end && strcmp(raw, "END") == 0) {
                                    erase(raw, sizeof raw);
                                    break;
                                }
                                erase(raw, sizeof raw);
                                if (!nl) break;
                                cur = nl + 1;
                            }
                            if (rc != VP_OK) {
                                erase(reply_buf, used);
                                reply_buf[0] = 0;
                            }
                            vlink_directory_close(dir);
                        }
                    }
                }
                vlink_session_close(session);
                vlink_session_release(session);
            }
        } else {
            rc = map_error(vrc);
        }
        vlink_node_close(node);
    }
    pthread_mutex_unlock(&g_vp_lock);
    return rc;
}

int vp_init_admin_identity(const char *home, const char *gateway, char device_pub[65]) {
    if (!device_pub) return VP_INVALID;
    device_pub[0] = 0;
    if (!home || !*home || !gateway || !vlink_service_key_valid(gateway)) return VP_INVALID;
    if (pthread_mutex_lock(&g_vp_lock)) return VP_STORAGE;
    int rc = VP_STORAGE;
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = home;
    options.config.identity_name = "veryPass-admin";
    options.config.bind_addr = "127.0.0.1";
    vlink_node *node = NULL;
    if (private_home(home) && !vlink_open(&options, &node)) {
        const char *pub = vlink_node_public_key(node);
        if (pub && strlen(pub) == 64) {
            char peers_path[544], tmp_path[560];
            int pn = snprintf(peers_path, sizeof peers_path, "%s/peers", home);
            int tn = snprintf(tmp_path, sizeof tmp_path, "%s/peers.tmp", home);
            if (pn > 0 && (size_t)pn < sizeof peers_path && tn > 0 && (size_t)tn < sizeof tmp_path) {
                (void)unlink(tmp_path);
                int open_flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
                open_flags |= O_NOFOLLOW;
#endif
                int fd = open(tmp_path, open_flags, 0600);
                if (fd >= 0) {
                    char line[160];
                    unsigned long long ts = (unsigned long long)time(NULL);
                    int wn = snprintf(line, sizeof line, "vlink-peers/1\n%s\t%llu\tlocal\tNAS-vlinkd\n", gateway, ts);
                    int wrote = (wn > 0 && (size_t)wn < sizeof line &&
                                 write(fd, line, (size_t)wn) == (ssize_t)wn && fsync(fd) == 0);
                    if (close(fd) == 0 && wrote && rename(tmp_path, peers_path) == 0) {
                        memcpy(device_pub, pub, 65);
                        rc = VP_OK;
                    } else {
                        (void)unlink(tmp_path);
                    }
                }
            }
        }
        vlink_node_close(node);
    }
    pthread_mutex_unlock(&g_vp_lock);
    return rc;
}

int vp_is_valid_key_hex(const char *id) {
    return vlink_service_key_valid(id);
}

int vp_is_private_lan_ipv4(const char *host) {
    return vlink_ep_is_private_lan_ipv4(host);
}

int vp_is_safe_host(const char *host) {
    return vlink_ep_is_safe_host(host);
}

int vp_is_valid_pin(const char *pin) {
    return vlink_ep_is_valid_pin(pin);
}

int vp_ep_build_stun_req(uint8_t out[20], const uint8_t txid[12]) {
    return vlink_ep_probe_build_stun_req(out, txid);
}

int vp_ep_validate_stun_resp(const uint8_t *buf, unsigned long len,
                             const uint8_t expected_txid[12]) {
    return vlink_ep_probe_validate_stun_resp(buf, (size_t)len, expected_txid);
}

int vp_ep_probe_host(const char *host, uint16_t port, uint32_t timeout_ms,
                     int *out_kind, uint32_t *out_rtt_ms, int *out_trusted,
                     char *out_note, unsigned long note_cap) {
    if (!out_kind || !out_rtt_ms || !out_trusted) return -1;
    vlink_ep_probe_result r;
    int rc = vlink_ep_probe_host(host, port, timeout_ms, &r);
    if (rc != 0) return rc;
    *out_kind = (int)r.kind;
    *out_rtt_ms = r.rtt_ms;
    *out_trusted = 0; /* Enforce advisory-only invariant at bridge boundary too */
    if (out_note && note_cap > 0) {
        snprintf(out_note, (size_t)note_cap, "%s", r.note);
    }
    return 0;
}
