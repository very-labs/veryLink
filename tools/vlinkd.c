/* Private NAS endpoint. Optional outbound relay, never a public control listener. */
#define _POSIX_C_SOURCE 200809L
#include <vlink/service.h>
#include <vlink/vlink.h>
#ifdef VLINKD_NAMED
#include <vlink/named.h>
#include <vlink/race.h>
#endif
#include "gateway/grants.h"
#include "vlink_handoff.h"
#include "vlink_phys_if.h"
#include "vlink_shortcode.h"
#include "monocypher.h"
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* One ordered request/reply exchange at a time per SDK session. */
enum { REQUEST = 0x66, RESPONSE = 0x67, MAX_SERVICES = 64, MAX_SDK_ENTRIES = 16,
       DEFAULT_MAX_CLIENTS = 64, DEFAULT_MAX_ROUTES = 128,
       MAX_LINE = 512, MAX_REPLY = 1024, INVITE_SECONDS = 120 };
static size_t MAX_CLIENTS = DEFAULT_MAX_CLIENTS;
static size_t MAX_ROUTES = DEFAULT_MAX_ROUTES;

typedef struct {
    int used;
    char service[64];
    char target_pub[65];
    uint8_t cand_count;
    vlink_handoff_cand cands[VLINK_HANDOFF_MAX_CANDS];
} sdk_entry;

typedef struct {
    vlink_service_id id;
    char ip[16], scope[272];
    char meta_cat[32], meta_title[96], meta_desc[256];
    uint16_t port;
    int paused;
    vlink_service_lease lease;
    vlink_session *owner;
} service;

typedef struct {
    vlink_session *session;
    char key[65], output[MAX_REPLY];
    int remote;
    int uplink_idx;
    int drain_sent;
    uint64_t deadline, idle_since, resolved, last_punch_ms;
} client;

typedef struct {
    service *svc;
    char subject[65], alias[32];
} route;

typedef struct {
    service *svc;
    char ticket[65], device[65], app[65];
    uint64_t expires;
} invitation;

static struct {
    vlink_node *node;
    sqlite3 *db;
    service services[MAX_SERVICES];
    size_t count;
    client *clients;
    route *routes;
    invitation invite;
    vlink_sc_ticket sc_ticket;
    service *sc_svc;
    char sc_grantor[65];
    uint64_t now, generation;
    uint32_t ttl;
    uint16_t port;
    int public_direct;          /* 1 when bound to dual-stack "::" (advertises live global IPv6 via DIRECT) */
    struct {
        char key[65];
        uint64_t last_ms;
        int used;
    } punch_rl[16];             /* Per-identity PUNCH rate limit (2000ms per key, immune to reconnect bypass) */
    uint64_t last_punch_ms;     /* Global PUNCH burst guard (200ms floor) */
    int has_punched;
    char admins[4][65];
    size_t admin_count;
    char relay_consumer[65];    /* Protected infrastructure consumer key (--relay CONSUMER_ID) */
    char protected_service[128]; /* Optional extra protected service name (VLINK_PROTECTED_SERVICE) */
    uint8_t handoff_key[32];    /* Per-gateway secret for signing DIRECT_SDK Handoff Tokens */
    sdk_entry sdks[MAX_SDK_ENTRIES];
} gw;

static int is_relay_consumer(const char *key) {
    return key && gw.relay_consumer[0] && !strcmp(gw.relay_consumer, key);
}

static uint64_t wall_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int is_protected_service(const char *name) {
    if (!name) return 0;
    if (!strcmp(name, "home/nas/welcome")) return 1;
    if (gw.protected_service[0]) return !strcmp(name, gw.protected_service);
    return !strcmp(name, "home/mobile/tls"); /* Safe default when VLINK_PROTECTED_SERVICE unset */
}

static int is_admin(const char *key);

static int subject_expired(const char *key) {
    if (is_admin(key)) return 0;
    char role[16];
    uint64_t exp = 0;
    /* Fail-closed on DB error so expired guests are never admitted on SQLITE_BUSY */
    if (!grants_role_get(gw.db, vlink_node_public_key(gw.node), key, wall_now_ms(), role, &exp)) return 1;
    return !strcmp(role, "expired");
}

static int is_guest(const char *key) {
    if (is_admin(key)) return 0;
    char role[16];
    uint64_t exp = 0;
    if (!grants_role_get(gw.db, vlink_node_public_key(gw.node), key, wall_now_ms(), role, &exp)) return 1;
    return !strcmp(role, "guest") || !strcmp(role, "expired");
}

static int is_operator(const char *key) {
    if (is_admin(key)) return 1;
    char role[16];
    uint64_t exp = 0;
    if (!grants_role_get(gw.db, vlink_node_public_key(gw.node), key, wall_now_ms(), role, &exp)) return 0;
    return !strcmp(role, "operator");
}

static unsigned number(const char *s, unsigned limit);

static int printable_token(const char *s, size_t max_len) {
    if (!s || !*s) return 0;
    size_t len = 0;
    for (; s[len]; ++len) {
        unsigned char ch = (unsigned char)s[len];
        if (ch < 33 || ch > 126 || len >= max_len) return 0;
    }
    return len > 0;
}

/* Read-only paged relay discovery (RELAYS <1..16>) strictly from HOME/relays (0600 regular file):
 *   <name> <public_host> <public_port> <64hex_relay_id> <entry_route> */
static void list_relays(client *c, unsigned cursor) {
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open("relays", flags);
    if (fd < 0) { strcpy(c->output, "END"); return; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) {
        close(fd);
        strcpy(c->output, "END");
        return;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) { close(fd); strcpy(c->output, "END"); return; }
    char buf[512];
    unsigned idx = 0;
    while (fgets(buf, sizeof buf, fp)) {
        size_t blen = strlen(buf);
        if (blen == sizeof buf - 1 && buf[blen - 1] != '\n') {
            /* Discard overlong line cleanly */
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {}
            continue;
        }
        char *p[6];
        int n = 0;
        for (char *s = buf; *s && n < 6; ) {
            while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
            if (!*s || *s == '#') break;
            p[n++] = s;
            while (*s && *s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') ++s;
            if (*s) *s++ = '\0';
        }
        unsigned port_num = (n == 5) ? number(p[2], 65535) : 0;
        if (n == 5 && port_num > 0 && printable_token(p[0], 32) && printable_token(p[1], 128) &&
            vlink_service_key_valid(p[3]) && vlink_service_name_valid(p[4])) {
            if (++idx == cursor) {
                int wn = snprintf(c->output, MAX_REPLY, "OK %s %s %u %s %s",
                                  p[0], p[1], port_num, p[3], p[4]);
                if (wn <= 0 || (size_t)wn >= MAX_REPLY) strcpy(c->output, "DENIED");
                fclose(fp);
                return;
            }
        }
    }
    fclose(fp);
    strcpy(c->output, "END");
}

static int is_admin(const char *key) {
    if (!key) return 0;
    for (size_t i = 0; i < gw.admin_count; ++i)
        if (!strcmp(key, gw.admins[i])) return 1;
    return 0;
}

static int parse_admins(const char *spec) {
    if (!spec || !*spec) return 0;
    gw.admin_count = 0;
    const char *p = spec;
    while (*p) {
        if (gw.admin_count >= 4) return 0;
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len != 64) return 0;
        memcpy(gw.admins[gw.admin_count], p, 64);
        gw.admins[gw.admin_count][64] = '\0';
        if (!vlink_service_key_valid(gw.admins[gw.admin_count]) ||
            is_admin(gw.admins[gw.admin_count])) return 0;
        gw.admin_count++;
        if (!comma) break;
        p = comma + 1;
        if (!*p) return 0;
    }
    return gw.admin_count > 0;
}
static volatile sig_atomic_t stopping;
static volatile sig_atomic_t draining;
static void stop(int sig) { (void)sig; stopping = 1; }
static void start_drain(int sig) { (void)sig; draining = 1; }

#ifdef VLINKD_NAMED
#define DEFAULT_MAX_UPLINKS 16
#define MAX_DYNAMIC_PER_ROUTE 8
static size_t MAX_UPLINKS = DEFAULT_MAX_UPLINKS;
static unsigned number(const char *s, unsigned limit);
typedef struct {
    const char *host, *relay, *peer, *name;
    uint16_t port;
    vlink_named *link;
    uint64_t next;
    unsigned backoff, idle_seconds;
    unsigned metrics_seconds;
    uint64_t started, report_at, since, online_ms, losses, failures, idle_closes;
    uint64_t previous_tx, previous_rx;
    vlink_result last_error;
    int online;
    int is_pool_template; /* 1 = wildcard "*" consumer route with dynamic standby auto-refill */
    int is_dynamic;       /* 1 = dynamically spawned standby slot (reaped when extra idle) */
} relay_uplink;

static relay_uplink *uplinks;
static size_t uplink_count;

static int configure_relay(char **args) {
    if (uplink_count >= MAX_UPLINKS) return 0;
    relay_uplink *u = &uplinks[uplink_count];
    memset(u, 0, sizeof *u);
    vlink_peer peer;
    struct in_addr ip;
    u->host = args[0];
    u->port = (uint16_t)number(args[1], 65535);
    u->relay = args[2]; u->peer = args[3]; u->name = args[4];
    u->backoff = 250;
    const char *idle = getenv("VLINK_RELAY_IDLE_SECONDS");
    u->idle_seconds = idle ? number(idle, 86400) : 300;
    if (!u->idle_seconds) return 0;
    const char *interval = getenv("VLINK_METRICS_SECONDS");
    if (interval && !(u->metrics_seconds = number(interval, 86400))) return 0;
    if (!u->port || inet_pton(AF_INET, u->host, &ip) != 1 ||
        ntohl(ip.s_addr) < 0x01000000 || ntohl(ip.s_addr) >= 0xe0000000 ||
        !vlink_service_name_valid(u->name) || !strcmp(u->relay, u->peer)) return 0;
    int wildcard = !strcmp(u->peer, "*");
    int has_template = 0;
    /* Allow multiple standby pool slots on the same (relay, name) ONLY for the SAME consumer peer! */
    for (size_t k = 0; k < uplink_count; ++k) {
        if (!strcmp(uplinks[k].relay, u->relay) && !strcmp(uplinks[k].name, u->name)) {
            if (strcmp(uplinks[k].peer, u->peer) != 0) return 0;
            if (uplinks[k].is_pool_template) has_template = 1;
        }
    }
    /* Relay ID must not be an admin/gateway/publisher; consumer key may be "*" (wildcard paired peer)
     * or any paired non-publisher peer (c->remote always blocks admin control verbs on relay sessions). */
    if (!vlink_service_key_valid(u->relay) || vlink_node_peer(gw.node, u->relay, &peer) ||
        is_admin(u->relay) || !strcmp(u->relay, vlink_node_public_key(gw.node))) return 0;
    if (!wildcard) {
        if (!vlink_service_key_valid(u->peer) || vlink_node_peer(gw.node, u->peer, &peer) ||
            !strcmp(u->peer, vlink_node_public_key(gw.node))) return 0;
    }
    for (size_t j = 0; j < gw.count; ++j) {
        if (!strcmp(gw.services[j].id.publisher, u->relay) ||
            (!wildcard && !strcmp(gw.services[j].id.publisher, u->peer))) return 0;
    }
    u->is_pool_template = (wildcard && !has_template);
    uplink_count++;
    return 1;
}

static void report_relay(void) {
    for (size_t k = 0; k < uplink_count; ++k) {
        relay_uplink *u = &uplinks[k];
        if (!u->host || !u->metrics_seconds || gw.now < u->report_at) continue;
        u->report_at = gw.now + u->metrics_seconds * 1000ULL;
        vlink_stats stats;
        vlink_named_carrier_stats(u->link, &stats);
        uint64_t up = u->online_ms + (u->online ? gw.now - u->since : 0);
        fprintf(stderr, "{\"component\":\"vlinkd\",\"route\":\"%s\",\"online\":%d,\"elapsed_ms\":%" PRIu64
                ",\"online_ms\":%" PRIu64 ",\"disconnects\":%" PRIu64 ",\"failures\":%" PRIu64
                ",\"last_error\":%d,\"idle_closes\":%" PRIu64 ",\"streams\":%u,\"srtt_ms\":%" PRIu64
                ",\"tx_bytes\":%" PRIu64 ",\"rx_bytes\":%" PRIu64 "}\n",
                u->name, u->online, gw.now - u->started, up, u->losses, u->failures,
                (int)u->last_error, u->idle_closes, vlink_session_forward_count(vlink_named_session(u->link)),
                stats.srtt_ms, u->previous_tx + stats.bytes_sent, u->previous_rx + stats.bytes_received);
    }
}

static void relay_pool_maintain(void) {
    /* For every wildcard "*" template route: keep at least 1 online idle standby slot (and at
     * most 1 connecting/backoff slot) up to MAX_DYNAMIC_PER_ROUTE, and ONLY reap a ready_idle
     * dynamic slot when ready_idle > 1 (never kills the sole online slot during template backoff!). */
    for (size_t t = 0; t < uplink_count; ++t) {
        relay_uplink *tpl = &uplinks[t];
        if (!tpl->is_pool_template || !tpl->host) continue;
        size_t total = 0, ready_idle = 0, connecting = 0;
        int extra_ready_dyn = -1;
        for (size_t k = 0; k < uplink_count; ++k) {
            relay_uplink *u = &uplinks[k];
            if (!u->host || strcmp(u->relay, tpl->relay) != 0 || strcmp(u->name, tpl->name) != 0)
                continue;
            total++;
            if (!u->link || !vlink_named_published(u->link)) {
                connecting++;
            } else if (!vlink_named_busy(u->link)) {
                ready_idle++;
                if (u->is_dynamic) extra_ready_dyn = (int)k;
            }
        }
        if (ready_idle == 0 && connecting == 0 && total < MAX_DYNAMIC_PER_ROUTE) {
            int dst = -1;
            for (size_t k = 0; k < uplink_count; ++k) {
                if (!uplinks[k].host) { dst = (int)k; break; }
            }
            if (dst < 0 && uplink_count < MAX_UPLINKS) dst = (int)(uplink_count++);
            if (dst >= 0) {
                relay_uplink *nu = &uplinks[dst];
                memset(nu, 0, sizeof *nu);
                nu->host = tpl->host;
                nu->port = tpl->port;
                nu->relay = tpl->relay;
                nu->peer = tpl->peer;
                nu->name = tpl->name;
                nu->backoff = 250;
                nu->idle_seconds = tpl->idle_seconds;
                nu->metrics_seconds = tpl->metrics_seconds;
                nu->is_dynamic = 1;
            }
        } else if (ready_idle > 1 && extra_ready_dyn >= 0) {
            relay_uplink *du = &uplinks[extra_ready_dyn];
            vlink_named_close(du->link);
            memset(du, 0, sizeof *du);
        }
    }
}

static void relay_step(void) {
    relay_pool_maintain();
    for (size_t k = 0; k < uplink_count; ++k) {
        relay_uplink *u = &uplinks[k];
        if (!u->host || gw.now < u->next) continue;
        if (!u->started) u->started = gw.now;
        vlink_result rc = VLINK_OK;
        if (!u->link)
            rc = vlink_named_start_session(gw.node, VLINK_NAMED_PUBLISH, u->host, u->port,
                u->relay, u->peer, u->name, gw.now, &u->link);
        if (!rc) rc = vlink_named_step(u->link, gw.now);
        if (rc) {
            vlink_stats stats;
            vlink_named_carrier_stats(u->link, &stats);
            u->previous_tx += stats.bytes_sent;
            u->previous_rx += stats.bytes_received;
            u->last_error = rc;
            ++u->failures;
            if (u->online) {
                ++u->losses;
                u->online_ms += gw.now - u->since;
                fprintf(stderr, "relay[%s] disconnected: %s\n", u->name, vlink_error_string(rc));
            }
            vlink_named_close(u->link);
            u->link = NULL;
            u->next = gw.now + u->backoff + gw.now % (u->backoff / 2);
            if (u->backoff < 8000) u->backoff *= 2;
            if (u->online) { printf("RELAY OFFLINE %s\n", u->name); fflush(stdout); }
            u->online = 0;
        } else if (!u->online && vlink_named_published(u->link)) {
            u->online = 1;
            u->since = gw.now;
            u->backoff = 250;
            printf("RELAY ONLINE %s\n", u->name); fflush(stdout);
        }
    }
}
#endif

static int private_ip(const char *ip) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip, &addr) != 1) return 0;
    uint32_t v = ntohl(addr.s_addr);
    return v == 0x7f000001 || v >> 24 == 10 || v >> 20 == 0xac1 || v >> 16 == 0xc0a8;
}

static unsigned number(const char *s, unsigned limit) {
    if (!*s || strlen(s) > 5 || s[strspn(s, "0123456789")]) return 0;
    unsigned n = (unsigned)strtoul(s, NULL, 10);
    return n <= limit ? n : 0;
}

static int split(char *line, char **parts, int cap) {
    int count = 0;
    char *state = NULL;
    for (char *s = strtok_r(line, " \t", &state); s; s = strtok_r(NULL, " \t", &state)) {
        if (count == cap) return -1;
        parts[count++] = s;
    }
    return count;
}

static service *lookup(const char *name) {
    for (size_t i = 0; i < gw.count; ++i)
        if (!strcmp(gw.services[i].id.name, name)) return &gw.services[i];
    return NULL;
}

static int load(FILE *fp, const char *bind_ip) {
    char *line = NULL, *parts[4];
    size_t cap = 0;
    ssize_t n;
    vlink_peer peer;
    while ((n = getline(&line, &cap, fp)) >= 0) {
        if (n > MAX_LINE || memchr(line, 0, (size_t)n)) goto invalid;
        line[strcspn(line, "\n")] = 0;
        if (n > 1 && line[n-2] == '\r') line[n-2] = 0;
        if (line[strspn(line, " \t")] == '#') continue;
        int fields = split(line, parts, 4);
        if (!fields) continue;
        if (fields != 4 || gw.count >= MAX_SERVICES || lookup(parts[0])) goto invalid;
        service *s = &gw.services[gw.count];
        if (!vlink_service_id_init(&s->id, parts[0], parts[1]) ||
            vlink_node_peer(gw.node, parts[1], &peer) || !private_ip(parts[2]) ||
            !(s->port = (uint16_t)number(parts[3], 65535)) ||
            ((!strcmp(bind_ip, parts[2]) || !strcmp(bind_ip, "::")) && s->port == gw.port)) goto invalid;
        strcpy(s->ip, parts[2]);
        /* A policy change must never redirect an existing grant to a new service. */
        int len = snprintf(s->scope, sizeof s->scope, "%s:%s:%s:%s:%u", vlink_node_public_key(gw.node),
                           parts[1], parts[0], parts[2], (unsigned)s->port);
        if (len <= 0 || (size_t)len >= sizeof s->scope) goto invalid;
        ++gw.count;
    }
    free(line);
    if (!feof(fp) || ferror(fp) || !gw.count || !gw.admin_count) return 0;
    for (size_t i = 0; i < gw.admin_count; ++i)
        if (vlink_node_peer(gw.node, gw.admins[i], &peer)) return 0;
    return 1;
invalid:
    free(line);
    return 0;
}

static void sanitize_meta_str(const char *src, size_t len, char *dst, size_t cap) {
    size_t w = 0;
    for (size_t i = 0; i < len && w + 1 < cap; ++i) {
        unsigned char ch = (unsigned char)src[i];
        if (ch < 32 || ch == 127) {
            dst[w++] = ' ';
        } else {
            dst[w++] = (char)ch;
        }
    }
    /* Avoid slicing a multi-byte UTF-8 codepoint at buffer cap. */
    if (w > 0 && w + 1 == cap) {
        while (w > 0 && (((unsigned char)dst[w - 1] & 0xC0u) == 0x80u)) --w;
        if (w > 0 && ((unsigned char)dst[w - 1] & 0x80u)) --w;
    }
    dst[w] = '\0';
}

/* Minimal JSON string field extractor inside an object slice [obj, end). */
static void extract_json_str(const char *obj, const char *end, const char *key, char *dst, size_t cap) {
    char pat[48];
    int pn = snprintf(pat, sizeof pat, "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof pat) return;
    const char *p = obj;
    while (p < end) {
        const char *hit = strstr(p, pat);
        if (!hit || hit >= end) return;
        p = hit + pn;
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
        if (p >= end || *p != ':') continue;
        ++p;
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
        if (p >= end || *p != '"') return;
        ++p;
        const char *val = p;
        while (p < end && *p != '"') {
            if (*p == '\\' && p + 1 < end) p += 2;
            else ++p;
        }
        if (p <= end) sanitize_meta_str(val, (size_t)(p - val), dst, cap);
        return;
    }
}

/* Percent-encode UTF-8 metadata into strict printable ASCII (33..126) for vlink_directory replies. */
static void pct_encode_ascii(const char *src, char *dst, size_t cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t w = 0;
    for (size_t i = 0; src[i]; ++i) {
        unsigned char c = (unsigned char)src[i];
        int safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (safe) {
            if (w + 1 >= cap) break;
            dst[w++] = (char)c;
        } else {
            if (w + 3 >= cap) break;
            dst[w++] = '%';
            dst[w++] = hex[c >> 4];
            dst[w++] = hex[c & 0x0fu];
        }
    }
    dst[w] = '\0';
}

/* Open optional sidecar `<services_path>.meta.json` BEFORE chdir(identity_home). */
static FILE *open_meta_file(const char *services_path) {
    if (!services_path || !*services_path) return NULL;
    char mpath[512];
    int mn = snprintf(mpath, sizeof mpath, "%s.meta.json", services_path);
    if (mn <= 0 || (size_t)mn >= sizeof mpath) return NULL;
    return fopen(mpath, "rb");
}

static void load_meta_fp(FILE *fp) {
    if (!fp) return;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return; }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 65536) { fclose(fp); return; }
    rewind(fp);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); return; }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[got] = '\0';
    for (size_t i = 0; i < gw.count; ++i) {
        char pat[96];
        int pn = snprintf(pat, sizeof pat, "\"%s\"", gw.services[i].id.name);
        if (pn <= 0 || (size_t)pn >= sizeof pat) continue;
        const char *hit = strstr(buf, pat);
        if (!hit) continue;
        const char *brace = strchr(hit + pn, '{');
        if (!brace) continue;
        const char *close_b = strchr(brace + 1, '}');
        if (!close_b) continue;
        extract_json_str(brace + 1, close_b, "category", gw.services[i].meta_cat, sizeof gw.services[i].meta_cat);
        extract_json_str(brace + 1, close_b, "title", gw.services[i].meta_title, sizeof gw.services[i].meta_title);
        extract_json_str(brace + 1, close_b, "description", gw.services[i].meta_desc, sizeof gw.services[i].meta_desc);
    }
    free(buf);
}

static int random_bytes(void *out, size_t len) {
    static int urandom_fd = -1;
    if (urandom_fd < 0) urandom_fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (urandom_fd < 0) return 0;
    unsigned char *p = out;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(urandom_fd, p + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (!n) return 0;
        got += (size_t)n;
    }
    return 1;
}

static int hex_secret(char *out, size_t bytes) {
    unsigned char buf[32];
    if (bytes > sizeof buf || !random_bytes(buf, bytes)) return 0;
    for (size_t i = 0; i < bytes; ++i) snprintf(out + 2*i, 3, "%02x", buf[i]);
    return 1;
}

static uint64_t service_bit(const service *s) {
    _Static_assert(MAX_SERVICES <= 64, "resolved service mask");
    return UINT64_C(1) << (s - gw.services);
}

static void refresh_routes(service *s) {
    for (size_t i = 0; i < MAX_ROUTES; ++i) {
        route *r = &gw.routes[i];
        if (r->svc != s) continue;
        if (s->owner && !s->paused && !subject_expired(r->subject) &&
            (is_admin(r->subject) || grants_has(gw.db, s->scope, r->subject, 0))) continue;
        vlink_result rc = vlink_forward_remove(gw.node, r->alias);
        if (rc && rc != VLINK_E_NOT_FOUND) stopping = 1;
        /* Signal the client immediately on loss of its last resolved service.
         * Leave the outer registration and unrelated directory sessions up. */
        for (size_t j = 0; j < MAX_CLIENTS; ++j) {
            client *c = &gw.clients[j];
            if (!c->remote || !(c->resolved & service_bit(s)) || strcmp(c->key, r->subject)) continue;
            c->resolved &= ~service_bit(s);
            if (!c->resolved) vlink_session_close(c->session);
        }
        *r = (route){0};
    }
}

static void cancel_invite(void) {
    vlink_pairing_cancel(gw.node);
    gw.invite = (invitation){0};
}

static void cancel_shortcode(void) {
    vlink_sc_burn(&gw.sc_ticket);
    gw.sc_svc = NULL;
    crypto_wipe(gw.sc_grantor, sizeof gw.sc_grantor);
}

static void withdraw(service *s) {
    vlink_service_release(&s->lease, s->lease.token, s->lease.generation);
    s->owner = NULL;
    if (gw.invite.svc == s) cancel_invite();
    if (gw.sc_svc == s) cancel_shortcode();
    refresh_routes(s);
}

static void resolve(client *c, service *s) {
    if (subject_expired(c->key)) return;
    if (!is_admin(c->key) && !grants_has(gw.db, s->scope, c->key, 0)) return;
    route *slot = NULL;
    for (size_t i = 0; i < MAX_ROUTES; ++i) {
        route *r = &gw.routes[i];
        if (r->svc == s && !strcmp(r->subject, c->key)) {
            c->resolved |= service_bit(s);
            snprintf(c->output, MAX_REPLY, "OK %s", r->alias);
            return;
        }
        if (!r->svc) slot = r;
    }
    if (!slot) { strcpy(c->output, "BUSY"); return; }
    /* Never reuse a previous stream name for a different service. */
    if (!hex_secret(slot->alias, 15)) return;
    for (size_t i = 0; i < MAX_ROUTES; ++i)
        if (gw.routes[i].svc && !strcmp(gw.routes[i].alias, slot->alias)) return;
    const char *ferr = vlink_forward_add(gw.node, slot->alias, s->ip, s->port);
    if (ferr) {
        if (!strcmp(ferr, "busy")) strcpy(c->output, "BUSY");
        return;
    }
    if (vlink_forward_allow(gw.node, slot->alias, c->key)) {
        vlink_forward_remove(gw.node, slot->alias);
        return;
    }
    slot->svc = s;
    c->resolved |= service_bit(s);
    strcpy(slot->subject, c->key);
    snprintf(c->output, MAX_REPLY, "OK %s", slot->alias);
}

static int same_ticket(const char *input, const char *expected) {
    if (strlen(input) != 64) return 0;
    unsigned diff = 0;
    for (size_t i = 0; i < 64; ++i) diff |= (unsigned)(input[i] ^ expected[i]);
    return !diff;
}

static void invite(client *c, service *s, const char *app) {
    if (app && (is_guest(c->key) || !vlink_service_key_valid(app) || !strcmp(app, c->key) ||
        !grants_has(gw.db, s->scope, c->key, 1))) return;
    /* The SDK currently has a single pending pairing secret per node.
     * Allow an authenticated admin issuing a fresh INVITE to supersede an unused pending invite. */
    if (gw.invite.svc) {
        if (!app && is_admin(c->key)) cancel_invite();
        else { strcpy(c->output, "BUSY"); return; }
    }
    invitation ticket = {.svc = s, .expires = gw.now + INVITE_SECONDS * 1000};
    if (!hex_secret(ticket.ticket, 32)) return;
    if (app) {
        strcpy(ticket.device, c->key);
        strcpy(ticket.app, app);
    }
    char *qr = vlink_pairing_text(gw.node, INVITE_SECONDS);
    if (!qr) return;
    int n = snprintf(c->output, MAX_REPLY, "OK %s %u %u %s", ticket.ticket,
                     INVITE_SECONDS, (unsigned)gw.port, qr);
    vlink_free(qr);
    if (n < 0 || n >= MAX_REPLY) { cancel_invite(); strcpy(c->output, "DENIED"); return; }
    gw.invite = ticket;
}

/* Page only through the caller's live grants. Never disclose LAN targets. */
static void list_visible(client *c, unsigned cursor) {
    unsigned visible = 0;
    for (size_t i = 0; i < gw.count; ++i) {
        service *s = &gw.services[i];
        if (!s->owner || (!is_admin(c->key) && strcmp(c->key, s->id.publisher) &&
            !grants_has(gw.db, s->scope, c->key, 0))) continue;
        if (++visible == cursor) {
            snprintf(c->output, MAX_REPLY, "OK %s %s", s->id.name, s->id.publisher);
            return;
        }
    }
    strcpy(c->output, "END");
}

static void summary_visible(client *c, unsigned start) {
    char *out = c->output;
    size_t cap = MAX_REPLY;
    size_t used = 0;
    unsigned visible = 0;
    unsigned next_cursor = 0;
    int count = 0;
    /* Reserve space for "OK 0000 " prefix (patched at end) */
    char body[MAX_REPLY];
    size_t bused = 0;
    for (size_t i = 0; i < gw.count; ++i) {
        service *s = &gw.services[i];
        if (!s->owner || s->lease.expires_ms <= gw.now) continue;
        ++visible;
        if (visible < start) continue;
        char dmy_dev[65], dmy_sub[65];
        int gres = grants_at(gw.db, s->scope, 1, dmy_dev, dmy_sub);
        if (gres < 0) { strcpy(out, "DENIED"); return; }
        int has_g = gres == 1 ? 1 : 0;
        uint64_t rem = s->lease.expires_ms - gw.now;
        char item[160];
        int n = snprintf(item, sizeof item, "%s%s,%" PRIu64 ",%c,%d",
                         count ? " " : "", s->id.name, rem, s->paused ? 'P' : 'A', has_g);
        if (n <= 0 || (size_t)n >= sizeof item) { strcpy(out, "DENIED"); return; }
        if (bused + (size_t)n + 16 >= cap) {
            next_cursor = visible;
            break;
        }
        memcpy(body + bused, item, (size_t)n);
        bused += (size_t)n;
        count++;
    }
    body[bused] = '\0';
    if (!count) {
        strcpy(out, "END");
        return;
    }
    used = (size_t)snprintf(out, cap, "OK %u %s", next_cursor, body);
    if (used >= cap) strcpy(out, "DENIED");
}

static void grants_all_visible(client *c, unsigned start) {
    char body[MAX_REPLY];
    size_t bused = 0;
    unsigned seq = 0, next_cursor = 0;
    int count = 0;
    for (size_t i = 0; i < gw.count; ++i) {
        service *s = &gw.services[i];
        if (!s->owner) continue;
        for (unsigned gi = 1; gi <= 256; ++gi) {
            char dev[65], sub[65];
            int found = grants_at(gw.db, s->scope, gi, dev, sub);
            if (found < 0) { strcpy(c->output, "DENIED"); return; }
            if (found == 0) break;
            ++seq;
            if (seq < start) continue;
            char item[256];
            int n = snprintf(item, sizeof item, "%s%s,%s,%s", count ? " " : "", s->id.name, dev, sub);
            if (n <= 0 || (size_t)n >= sizeof item) { strcpy(c->output, "DENIED"); return; }
            if (bused + (size_t)n + 16 >= MAX_REPLY) {
                next_cursor = seq;
                goto done;
            }
            memcpy(body + bused, item, (size_t)n);
            bused += (size_t)n;
            count++;
        }
    }
done:
    body[bused] = '\0';
    if (!count) { strcpy(c->output, "END"); return; }
    size_t used = (size_t)snprintf(c->output, MAX_REPLY, "OK %u %s", next_cursor, body);
    if (used >= MAX_REPLY) strcpy(c->output, "DENIED");
}

static sdk_entry *sdk_lookup(const char *svc_name, int create) {
    sdk_entry *free_slot = NULL;
    for (size_t i = 0; i < MAX_SDK_ENTRIES; ++i) {
        if (gw.sdks[i].used && !strcmp(gw.sdks[i].service, svc_name)) return &gw.sdks[i];
        if (!gw.sdks[i].used && !free_slot) free_slot = &gw.sdks[i];
    }
    if (create && free_slot) {
        memset(free_slot, 0, sizeof *free_slot);
        free_slot->used = 1;
        snprintf(free_slot->service, sizeof free_slot->service, "%s", svc_name);
        return free_slot;
    }
    return NULL;
}

static int public_unicast_ip(const char *s) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, s, &a4) == 1) {
        uint32_t ip = ntohl(a4.s_addr);
        uint32_t f = ip >> 24;
        if (f == 0u || f == 10u || f == 127u || f >= 224u) return 0;
        if ((ip >> 20) == 0xac1u || (ip >> 16) == 0xc0a8u || (ip >> 16) == 0xa9feu) return 0;
        if ((ip & 0xffc00000u) == 0x64400000u) return 0; /* 100.64.0.0/10 CGNAT */
        if ((ip & 0xfffe0000u) == 0xc6120000u) return 0; /* 198.18.0.0/15 Fake-IP */
        /* Reject RFC 5737 TEST-NET-1/2/3 & RFC 6890 192.0.0.0/24 (IETF protocol assignments / DS-Lite) */
        if ((ip >> 8) == 0xc00000u || (ip >> 8) == 0xc00002u || (ip >> 8) == 0xc63364u || (ip >> 8) == 0xcb0071u) return 0;
        return 1;
    }
    if (inet_pton(AF_INET6, s, &a6) == 1) {
        const uint8_t *b = a6.s6_addr;
        /* Strictly allowlist IANA Global Unicast 2000::/3 (blocks ::/96, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, ULA, link/site-local, multicast) */
        if ((b[0] & 0xe0u) != 0x20u) return 0;
        /* Reject 2001:db8::/32 (RFC 3849 doc), 2001::/32 (Teredo), 2002::/16 (6to4 embedded IPv4) */
        if (b[0] == 0x20u && b[1] == 0x01u && b[2] == 0x0du && b[3] == 0xb8u) return 0;
        if (b[0] == 0x20u && b[1] == 0x01u && b[2] == 0x00u && b[3] == 0x00u) return 0;
        if (b[0] == 0x20u && b[1] == 0x02u) return 0;
        return 1;
    }
    return 0;
}

static void handle(client *c, char *line) {
    char *p[8];
    int n = split(line, p, 8);
    strcpy(c->output, "DENIED");
    if (n < 1 || (n == 1 && strcmp(p[0], "DIRECT"))) return;
    /* A relay admission is never an administrative or enrollment channel. */
    if (c->remote && strcmp(p[0], "LIST") && strcmp(p[0], "STATUS") &&
        strcmp(p[0], "RESOLVE") && strcmp(p[0], "RELAYS") && strcmp(p[0], "DIRECT") &&
        strcmp(p[0], "PUNCH") && strcmp(p[0], "SDK_HANDOFF")) return;
    if (subject_expired(c->key)) return;
    int admin = !c->remote && is_admin(c->key);
    int op = !c->remote && is_operator(c->key);
    if (n == 6 && !strcmp(p[0], "SDK_REGISTER") && admin &&
        vlink_service_name_valid(p[1]) && strlen(p[1]) < sizeof(gw.sdks[0].service) &&
        vlink_service_key_valid(p[2])) {
        if (p[3][0] < '0' || p[3][0] > '3' || p[3][1] != '\0') return;
        unsigned tier = (unsigned)(p[3][0] - '0');
        unsigned port = number(p[5], 65535);
        if (!port || !*p[4] || strlen(p[4]) >= 64) return;
        sdk_entry *e = sdk_lookup(p[1], 1);
        if (!e) { strcpy(c->output, "BUSY"); return; }
        /* If target_pub changed for an existing service, clear stale candidates from old target */
        if (e->target_pub[0] && strcmp(e->target_pub, p[2]) != 0) e->cand_count = 0;
        strcpy(e->target_pub, p[2]);
        int idx = -1;
        for (uint8_t i = 0; i < e->cand_count; ++i)
            if (e->cands[i].tier == (uint8_t)tier) { idx = i; break; }
        if (idx < 0) {
            if (e->cand_count >= VLINK_HANDOFF_MAX_CANDS) { strcpy(c->output, "BUSY"); return; }
            idx = e->cand_count++;
        }
        e->cands[idx].tier = (uint8_t)tier;
        e->cands[idx].port = (uint16_t)port;
        snprintf(e->cands[idx].host, sizeof e->cands[idx].host, "%s", p[4]);
        strcpy(c->output, "OK");
        return;
    }
    if (n == 2 && !strcmp(p[0], "SDK_HANDOFF") &&
        vlink_service_name_valid(p[1]) && strlen(p[1]) < sizeof(gw.sdks[0].service)) {
        sdk_entry *e = sdk_lookup(p[1], 0);
        if (!e || e->cand_count == 0) return;
        service *svc = lookup(p[1]);
        if (svc) {
            if (svc->paused) return;
            if (!is_admin(c->key) && !grants_has(gw.db, svc->scope, c->key, 0)) return;
        } else if (!admin) {
            /* Remote relay sessions (admin == 0) cannot bypass configured service policy */
            return;
        }
        vlink_handoff_token tok;
        memset(&tok, 0, sizeof tok);
        snprintf(tok.service, sizeof tok.service, "%s", e->service);
        strcpy(tok.target_pub, e->target_pub);
        strcpy(tok.client_pub, c->key);
        tok.issued_ms = wall_now_ms();
        uint64_t exp_limit = tok.issued_ms + 300000ULL; /* Max 5-minute handoff lifetime */
        if (admin) {
            strcpy(tok.role, "admin");
        } else if (is_admin(c->key)) {
            /* Relay session from an admin device is data-plane only -> cap role at "member" */
            strcpy(tok.role, "member");
        } else {
            uint64_t role_exp = 0;
            if (!grants_role_get(gw.db, vlink_node_public_key(gw.node), c->key, tok.issued_ms, tok.role, &role_exp) ||
                !strcmp(tok.role, "expired")) return;
            if (role_exp > 0) {
                if (role_exp <= tok.issued_ms) return;
                if (role_exp < exp_limit) exp_limit = role_exp; /* Never exceed guest TTL */
            }
        }
        tok.expires_ms = exp_limit;
        tok.cand_count = e->cand_count;
        memcpy(tok.cands, e->cands, sizeof tok.cands);
        uint8_t wire[VLINK_HANDOFF_MAX_WIRE];
        size_t wlen = 0;
        if (vlink_handoff_issue(&tok, gw.handoff_key, wire, sizeof wire, &wlen) != 0) return;
        if (3u + wlen * 2u >= MAX_REPLY) return;
        memcpy(c->output, "OK ", 3);
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < wlen; ++i) {
            c->output[3 + 2 * i]     = hex[wire[i] >> 4];
            c->output[3 + 2 * i + 1] = hex[wire[i] & 0x0fu];
        }
        c->output[3 + 2 * wlen] = '\0';
        return;
    }
    if (n == 2 && !strcmp(p[0], "LIST")) {
        unsigned cursor = number(p[1], MAX_SERVICES + 1);
        if (cursor) list_visible(c, cursor);
        return;
    }
    if (n == 2 && !strcmp(p[0], "META")) {
        service *s = lookup(p[1]);
        if (!s) return;
        /* Enforce identical visibility ACL as LIST/STATUS: never leak service descriptions to unauthorized peers. */
        int can_read = is_admin(c->key) || is_operator(c->key) || !strcmp(s->id.publisher, c->key) ||
                       (!subject_expired(c->key) && grants_has(gw.db, s->scope, c->key, 0));
        if (!can_read) return;
        if (!s->meta_title[0] && !s->meta_desc[0]) {
            strcpy(c->output, "END");
            return;
        }
        char safe_cat[32];
        size_t cw = 0;
        for (size_t i = 0; s->meta_cat[i] && cw + 1 < sizeof safe_cat; ++i) {
            unsigned char ch = (unsigned char)s->meta_cat[i];
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
                safe_cat[cw++] = (char)ch;
            }
        }
        safe_cat[cw] = '\0';
        const char *cat = safe_cat[0] ? safe_cat : "-";
        char enc_t[288], enc_d[512];
        pct_encode_ascii(s->meta_title[0] ? s->meta_title : s->id.name, enc_t, sizeof enc_t);
        pct_encode_ascii(s->meta_desc[0] ? s->meta_desc : "-", enc_d, sizeof enc_d);
        int wn = snprintf(c->output, MAX_REPLY, "OK %s %s %s", cat, enc_t, enc_d);
        if (wn <= 0 || (size_t)wn >= MAX_REPLY) strcpy(c->output, "END");
        return;
    }
    if (n == 1 && !strcmp(p[0], "DIRECT")) {
        /* Minimal info disclosure: only admin, operator, publisher, or a non-expired peer with >=1
         * active grant may learn the gateway's live public IPv6 direct candidate (zero DDNS needed). */
        int can_read = (is_admin(c->key) || is_operator(c->key));
        if (!can_read && !subject_expired(c->key)) {
            for (size_t i = 0; i < gw.count; ++i) {
                if (!strcmp(gw.services[i].id.publisher, c->key) ||
                    grants_has(gw.db, gw.services[i].scope, c->key, 0)) {
                    can_read = 1;
                    break;
                }
            }
        }
        if (!can_read) return;
        uint16_t tport = vlink_node_tcp_port(gw.node);
        uint16_t uport = vlink_node_udp_port(gw.node);
        /* Do not advertise DIRECT while draining (tcp_fd closed -> tport == 0). */
        if (!gw.public_direct || !tport) {
            strcpy(c->output, "END");
            return;
        }
        vlink_phys_iface ifs[VLINK_PHYS_MAX_IFACES];
        int nif = vlink_phys_enumerate(ifs, VLINK_PHYS_MAX_IFACES, 1);
        for (int i = 0; i < nif; ++i) {
            if (ifs[i].addr.family != VLINK_IPV6) continue;
            char ip6[INET6_ADDRSTRLEN];
            if (!inet_ntop(AF_INET6, ifs[i].addr.address, ip6, sizeof ip6)) continue;
            if (!public_unicast_ip(ip6)) continue;
            int wn = snprintf(c->output, MAX_REPLY, "OK %s %u %u", ip6, (unsigned)tport, (unsigned)uport);
            if (wn > 0 && (size_t)wn < MAX_REPLY) return;
        }
        strcpy(c->output, "END");
        return;
    }
    if (n == 3 && !strcmp(p[0], "PUNCH")) {
        /* Authorized-only outbound UDP pinhole punch (strict public unicast + port>=1024 + per-client 2s rate-limit) */
        int can_punch = (is_admin(c->key) || is_operator(c->key));
        if (!can_punch && !subject_expired(c->key)) {
            for (size_t i = 0; i < gw.count; ++i) {
                if (!strcmp(gw.services[i].id.publisher, c->key) ||
                    grants_has(gw.db, gw.services[i].scope, c->key, 0)) {
                    can_punch = 1;
                    break;
                }
            }
        }
        unsigned uport = number(p[2], 65535);
        if (!can_punch || !gw.public_direct || uport < 1024u || !public_unicast_ip(p[1])) return;
        /* Per-identity 2000ms rate limit (persists across reconnects/parallel sessions) + 200ms global floor */
        int rl_idx = -1, oldest_idx = 0;
        for (int i = 0; i < 16; ++i) {
            if (gw.punch_rl[i].used && !strcmp(gw.punch_rl[i].key, c->key)) { rl_idx = i; break; }
            if (!gw.punch_rl[i].used && rl_idx < 0) { oldest_idx = i; break; }
            if (gw.punch_rl[i].used && gw.punch_rl[i].last_ms < gw.punch_rl[oldest_idx].last_ms) oldest_idx = i;
        }
        if ((rl_idx >= 0 && gw.now >= gw.punch_rl[rl_idx].last_ms && (gw.now - gw.punch_rl[rl_idx].last_ms) < 2000ULL) ||
            (gw.has_punched && gw.now >= gw.last_punch_ms && (gw.now - gw.last_punch_ms) < 200ULL)) {
            strcpy(c->output, "BUSY");
            return;
        }
        int slot = (rl_idx >= 0) ? rl_idx : oldest_idx;
        gw.punch_rl[slot].used = 1;
        snprintf(gw.punch_rl[slot].key, sizeof gw.punch_rl[slot].key, "%s", c->key);
        gw.punch_rl[slot].last_ms = gw.now;
        gw.last_punch_ms = gw.now;
        gw.has_punched = 1;
        if (vlink_node_send_punch(gw.node, p[1], (uint16_t)uport) == 0) strcpy(c->output, "OK");
        return;
    }
    if (n == 2 && !strcmp(p[0], "SHORTCODE")) {
        service *s = lookup(p[1]);
        /* Match INVITE security model: non-remote, live & unpaused service, admin or active owner only (no op escalation!) */
        if (!s || c->remote || !s->owner || s->paused || !(admin || s->owner == c->session)) return;
        if (is_protected_service(s->id.name) && !admin) return;
        if (gw.sc_ticket.active && gw.now < gw.sc_ticket.expires_ms && gw.sc_svc != s) {
            strcpy(c->output, "BUSY");
            return;
        }
        uint8_t host_pub[32], ent[16], salt[16];
        const char *gpub = vlink_node_public_key(gw.node);
        if (!gpub || !vlink_service_key_valid(gpub)) return;
        for (size_t i = 0; i < 32; ++i) {
            unsigned hi = (gpub[i*2] <= '9') ? (unsigned)(gpub[i*2] - '0') : (unsigned)(gpub[i*2] - 'a' + 10);
            unsigned lo = (gpub[i*2+1] <= '9') ? (unsigned)(gpub[i*2+1] - '0') : (unsigned)(gpub[i*2+1] - 'a' + 10);
            host_pub[i] = (uint8_t)((hi << 4) | lo);
        }
        if (!random_bytes(ent, sizeof ent) || !random_bytes(salt, sizeof salt)) {
            crypto_wipe(ent, sizeof ent);
            crypto_wipe(salt, sizeof salt);
            return;
        }
        char code[VLINK_SC_CODE_MAX];
        if (vlink_sc_create(&gw.sc_ticket, VLINK_SC_BASE32_8, host_pub, ent, salt,
                            gw.now, 120000ULL, code, sizeof code) != 0) {
            crypto_wipe(ent, sizeof ent);
            crypto_wipe(salt, sizeof salt);
            return;
        }
        gw.sc_svc = s;
        snprintf(gw.sc_grantor, sizeof gw.sc_grantor, "%s", c->key);
        char salt_hex[33];
        static const char hx[] = "0123456789abcdef";
        for (size_t i = 0; i < 16; ++i) {
            salt_hex[i*2] = hx[salt[i] >> 4];
            salt_hex[i*2+1] = hx[salt[i] & 0xfu];
        }
        salt_hex[32] = '\0';
        snprintf(c->output, MAX_REPLY, "OK %s %s 120", code, salt_hex);
        crypto_wipe(ent, sizeof ent);
        crypto_wipe(salt, sizeof salt);
        crypto_wipe(code, sizeof code);
        return;
    }
    if (n == 3 && !strcmp(p[0], "CLAIM_CODE")) {
        service *s = lookup(p[1]);
        if (!s || !s->owner || s->paused || !gw.sc_ticket.active || gw.sc_svc != s ||
            !vlink_service_key_valid(p[2])) return;
        uint8_t cand_psk[32];
        for (size_t i = 0; i < 32; ++i) {
            unsigned hi = (p[2][i*2] <= '9') ? (unsigned)(p[2][i*2] - '0') : (unsigned)(p[2][i*2] - 'a' + 10);
            unsigned lo = (p[2][i*2+1] <= '9') ? (unsigned)(p[2][i*2+1] - '0') : (unsigned)(p[2][i*2+1] - 'a' + 10);
            cand_psk[i] = (uint8_t)((hi << 4) | lo);
        }
        int ok = (vlink_sc_verify_and_consume(&gw.sc_ticket, cand_psk, gw.now) == 0);
        crypto_wipe(cand_psk, sizeof cand_psk);
        if (ok) {
            cancel_shortcode();
            /* Root device grant (same as INVITE/ENROLL), never a delegated child of an ungranted admin. */
            if (grants_add(gw.db, s->scope, c->key, c->key) == 1) strcpy(c->output, "OK");
        } else if (!gw.sc_ticket.active) {
            cancel_shortcode();
        }
        return;
    }
    if (n == 2 && !strcmp(p[0], "RELAYS")) {
        /* Minimal info disclosure: only admin, operator, service owner, or a non-expired peer
         * with >=1 active grant may read relay topology (revoked/expired peers get uniform DENIED). */
        int can_read_relays = (is_admin(c->key) || is_operator(c->key));
        if (!can_read_relays && !subject_expired(c->key)) {
            for (size_t i = 0; i < gw.count; ++i) {
                if (!strcmp(gw.services[i].id.publisher, c->key) ||
                    grants_has(gw.db, gw.services[i].scope, c->key, 0)) {
                    can_read_relays = 1;
                    break;
                }
            }
        }
        unsigned cursor = can_read_relays ? number(p[1], 17) : 0;
        if (cursor) list_relays(c, cursor);
        return;
    }
    if (n == 2 && !strcmp(p[0], "SUMMARY") && (admin || op)) {
        unsigned cursor = number(p[1], MAX_SERVICES + 1);
        if (cursor) summary_visible(c, cursor);
        return;
    }
    if (n == 2 && !strcmp(p[0], "GRANTS_ALL") && admin) {
        unsigned cursor = number(p[1], 99999);
        if (cursor) grants_all_visible(c, cursor);
        return;
    }
    if ((n == 3 || n == 4) && !strcmp(p[0], "ROLE_SET") && admin && vlink_service_key_valid(p[1])) {
        if (is_admin(p[1])) return; /* CLI-pinned admins cannot be downgraded via ROLE_SET */
        uint64_t exp = 0;
        if (n == 4) {
            unsigned ttl_s = number(p[3], 86400 * 30);
            if (!ttl_s) return;
            exp = wall_now_ms() + (uint64_t)ttl_s * 1000ULL;
        }
        if (!grants_role_set(gw.db, vlink_node_public_key(gw.node), p[1], p[2], exp)) return;
        for (size_t i = 0; i < gw.count; ++i) refresh_routes(&gw.services[i]);
        strcpy(c->output, "OK");
        return;
    }
    if (n == 2 && !strcmp(p[0], "ROLE_GET") && vlink_service_key_valid(p[1]) && (admin || !strcmp(c->key, p[1]))) {
        if (is_admin(p[1])) {
            strcpy(c->output, "OK admin 0");
            return;
        }
        char role[16];
        uint64_t exp = 0;
        uint64_t wnow = wall_now_ms();
        if (!grants_role_get(gw.db, vlink_node_public_key(gw.node), p[1], wnow, role, &exp)) return;
        uint64_t rem = (exp > wnow) ? (exp - wnow) : 0;
        snprintf(c->output, MAX_REPLY, "OK %s %" PRIu64, role, rem);
        return;
    }
    if (n == 2 && !strcmp(p[0], "REVOKE_DEVICE") && admin && vlink_service_key_valid(p[1])) {
        if (is_admin(p[1])) return; /* CLI-pinned admins must be rotated via config/hot-swap, never fake-OK */
        if (is_relay_consumer(p[1])) return; /* Protect relay uplink bridge consumer from accidental lockout */
        if (!grants_drop_device_protected(gw.db, vlink_node_public_key(gw.node), p[1], gw.relay_consumer)) return;
        (void)grants_role_delete(gw.db, vlink_node_public_key(gw.node), p[1]);
        cancel_invite();
        cancel_shortcode();
        for (size_t i = 0; i < gw.count; ++i) refresh_routes(&gw.services[i]);
        strcpy(c->output, "OK");
        return;
    }
    service *s = lookup(p[1]);
    if (!s) return;
    int owner = !strcmp(c->key, s->id.publisher);
    if (n == 3 && !strcmp(p[0], "GRANTS") && (owner || admin)) {
        char device[65], subject[65];
        int found = grants_at(gw.db, s->scope, number(p[2], 99999), device, subject);
        if (found == 1) snprintf(c->output, MAX_REPLY, "OK %s %s", device, subject);
        else if (!found) strcpy(c->output, "END");
        return;
    }
    if (n == 3 && !strcmp(p[0], "REVOKE") && vlink_service_key_valid(p[2])) {
        if (is_admin(p[2])) return; /* CLI-pinned admins must be rotated via config/hot-swap */
        if (is_relay_consumer(p[2]) && is_protected_service(s->id.name)) return; /* Protect configured bridge */
        const char *parent = owner || admin ? NULL : c->key;
        if (parent && !grants_has(gw.db, s->scope, parent, 1)) return;
        const char *prot = is_protected_service(s->id.name) ? gw.relay_consumer : NULL;
        if (!grants_drop_protected(gw.db, s->scope, p[2], parent, prot)) return;
        invitation *t = &gw.invite;
        if (t->svc == s && (!parent || (!strcmp(parent, t->device) && !strcmp(t->app, p[2]))))
            cancel_invite();
        if (!parent && gw.sc_svc == s) cancel_shortcode();
        refresh_routes(s);
    } else if (n == 2 && !strcmp(p[0], "CANCEL")) {
        if (!owner && !admin && (gw.invite.svc != s || strcmp(gw.invite.device, c->key))) return;
        if (gw.invite.svc == s) cancel_invite();
        if ((owner || admin) && gw.sc_svc == s) cancel_shortcode();
    } else if (n == 2 && !strcmp(p[0], "PUBLISH") && owner) {
        uint64_t token;
        if (s->owner) { strcpy(c->output, "BUSY"); return; }
        if (!random_bytes(&token, sizeof token) || !vlink_service_grant(&s->lease, &s->id,
            token, ++gw.generation, gw.now, gw.ttl)) return;
        s->owner = c->session;
        snprintf(c->output, MAX_REPLY, "OK %016" PRIx64 " %016" PRIx64 " %u",
                 token, s->lease.generation, gw.ttl);
        return;
    } else if (n == 4 && owner && s->owner == c->session &&
               (!strcmp(p[0], "RENEW") || !strcmp(p[0], "WITHDRAW"))) {
        char token[17], generation[17];
        snprintf(token, sizeof token, "%016" PRIx64, s->lease.token);
        snprintf(generation, sizeof generation, "%016" PRIx64, s->lease.generation);
        if (strcmp(token, p[2]) || strcmp(generation, p[3])) return;
        if (!strcmp(p[0], "WITHDRAW")) withdraw(s);
        else if (!vlink_service_renew(&s->lease, s->lease.token, s->lease.generation, gw.now, gw.ttl)) return;
    } else if (!s->owner) return;
    else if (n == 2 && !strcmp(p[0], "INVITE") && (s->owner == c->session || admin)) {
        invite(c, s, NULL);
        return;
    } else if (n == 3 && !strcmp(p[0], "DELEGATE")) {
        invite(c, s, p[2]);
        return;
    } else if (n == 3 && !strcmp(p[0], "ENROLL")) {
        invitation *t = &gw.invite;
        if (t->svc && gw.now >= t->expires) { cancel_invite(); return; }
        if (t->svc != s || !same_ticket(p[2], t->ticket) || (t->app[0] && strcmp(t->app, c->key))) return;
        int added = grants_add(gw.db, s->scope, t->device[0] ? t->device : c->key, c->key);
        cancel_invite();
        if (!added) return;
    } else if (n == 2 && !strcmp(p[0], "PAUSE") && (admin || op)) {
        if (is_protected_service(s->id.name)) return;
        s->paused = 1;
        if (gw.sc_svc == s) cancel_shortcode();
        refresh_routes(s);
    } else if (n == 2 && !strcmp(p[0], "RESUME") && (admin || op)) {
        s->paused = 0;
        refresh_routes(s);
    } else if (n == 2 && !strcmp(p[0], "RESOLVE")) {
        if (s->paused) return;
        resolve(c, s);
        return;
    } else if (n == 2 && !strcmp(p[0], "STATUS") &&
               (owner || is_admin(c->key) || is_operator(c->key) ||
                (!subject_expired(c->key) && grants_has(gw.db, s->scope, c->key, 0)))) {
        if (s->lease.expires_ms <= gw.now) return;
        snprintf(c->output, MAX_REPLY, "OK %s %" PRIu64 " %s",
                 s->id.publisher, s->lease.expires_ms - gw.now,
                 s->paused ? "PAUSED" : "ACTIVE");
        return;
    } else return;
    strcpy(c->output, "OK");
}

static void accepted(void *ctx, vlink_session *session) {
    (void)ctx;
    if (draining) { vlink_session_close(session); return; }
    int remote = 0;
    int u_idx = -1;
#ifdef VLINKD_NAMED
    for (int i = 0; i < vlink_session_path_count(session); ++i) {
        vlink_path_snapshot path;
        if (vlink_session_path_snapshot(session, i, &path)) { vlink_session_close(session); return; }
        if (path.id == VLINK_PATH_RELAY_ID) remote = 1;
    }
    if (remote) {
        for (size_t k = 0; k < uplink_count; ++k) {
            if (uplinks[k].link && vlink_named_accept_session(uplinks[k].link, session) == VLINK_OK) {
                u_idx = (int)k;
                break;
            }
        }
        if (u_idx < 0) {
            vlink_session_close(session);
            return;
        }
    }
#endif
    for (size_t i = 0; i < MAX_CLIENTS; ++i) {
        client *c = &gw.clients[i];
        if (c->session) continue;
        if ((!remote && vlink_session_enable_messages(session)) || vlink_session_retain(session)) break;
        c->session = session;
        c->remote = remote;
        c->uplink_idx = u_idx;
        c->deadline = gw.now + 15000;
        return;
    }
    vlink_session_close(session);
}

static void detach(client *c) {
    for (size_t i = 0; i < gw.count; ++i)
        if (gw.services[i].owner == c->session) withdraw(&gw.services[i]);
    vlink_session_close(c->session);
    vlink_session_release(c->session);
    char id[65];
    strcpy(id, c->key);
    *c = (client){0};
    for (size_t i = 0; i < MAX_CLIENTS; ++i)
        if (gw.clients[i].session && !strcmp(id, gw.clients[i].key)) return;
    for (size_t i = 0; i < MAX_ROUTES; ++i) {
        route *r = &gw.routes[i];
        if (r->svc && !strcmp(id, r->subject)) {
            vlink_forward_remove(gw.node, r->alias);
            *r = (route){0};
        }
    }
}

static void process(client *c) {
    vlink_session *s = c->session;
    if (vlink_session_get_state(s) != VLINK_OPEN) {
        if (vlink_session_get_state(s) == VLINK_CLOSED || gw.now >= c->deadline) detach(c);
        return;
    }
    vlink_peer peer;
    if (vlink_session_peer(s, &peer) || vlink_peer_device_id(&peer, c->key)) { detach(c); return; }
#ifdef VLINKD_NAMED
    if (c->remote) {
        if (c->uplink_idx < 0 || (size_t)c->uplink_idx >= uplink_count) { detach(c); return; }
        relay_uplink *u = &uplinks[c->uplink_idx];
        if (!u->host || !u->peer || !u->link || s != vlink_named_session(u->link)) {
            detach(c); return;
        }
        const char *expect = !strcmp(u->peer, "*") ? vlink_named_active_peer(u->link) : u->peer;
        if (!expect || strcmp(c->key, expect) != 0 || subject_expired(c->key)) {
            detach(c); return;
        }
        /* Enforce publisher isolation + per-peer cap (<=2 concurrent remote sessions) on wildcard pool */
        if (!strcmp(u->peer, "*")) {
            for (size_t j = 0; j < gw.count; ++j)
                if (!strcmp(gw.services[j].id.publisher, c->key)) { detach(c); return; }
            unsigned same_peer = 0;
            for (size_t j = 0; j < MAX_CLIENTS; ++j)
                if (gw.clients[j].session && gw.clients[j].remote && !strcmp(gw.clients[j].key, c->key))
                    same_peer++;
            if (same_peer > 2u) { detach(c); return; }
        }
        /* Directory polling is not business activity. Quiet open streams are. */
        if (!c->idle_since || vlink_session_forward_count(s)) c->idle_since = gw.now;
        if (gw.now - c->idle_since >= u->idle_seconds * 1000ULL) {
            ++u->idle_closes;
            detach(c);
            return;
        }
    }
#endif
    if (!c->output[0]) {
        uint8_t kind;
        char line[MAX_LINE + 1];
        size_t n;
        vlink_result rc = vlink_session_recv_message_ex(s, &kind, line, MAX_LINE, &n);
        if (rc == VLINK_E_WOULD_BLOCK) return;
        if (rc || kind != REQUEST || !n) { detach(c); return; }
        for (size_t i = 0; i < n; ++i)
            if (line[i] < 32 || line[i] > 126) { detach(c); return; }
        line[n] = 0;
        handle(c, line);
        c->deadline = gw.now + 5000;
    }
    vlink_result rc = vlink_session_send_message_ex(s, RESPONSE, c->output, strlen(c->output));
    if (!rc) memset(c->output, 0, sizeof c->output);
    else if (rc != VLINK_E_WOULD_BLOCK || gw.now >= c->deadline) detach(c);
}

static int run(FILE *lock_fp, int holds_lock, const char *const *scopes, int scope_count) {
    uint64_t last_role_sweep = 0;
    uint64_t drain_started_at = 0;
    int drain_started = 0;
    int reconciled = holds_lock;
    while (!stopping) {
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 1;
        gw.now = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
        /* In --reuse-port blue/green mode, wait until old vN releases vlinkd.lock before
         * taking active ownership (reconciling grants_v1 and registering --relay uplinks). */
        if (!holds_lock && !drain_started && lock_fp) {
            struct flock lk = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
            if (fcntl(fileno(lock_fp), F_SETLK, &lk) == 0) {
                holds_lock = 1;
                if (!reconciled && scopes && scope_count > 0) {
                    (void)grants_reconcile(gw.db, vlink_node_public_key(gw.node), scopes, scope_count);
                    reconciled = 1;
                }
            }
        }
        /* SIGUSR1 zero-downtime graceful drain: stop accepting new TCP connections, release
         * active lock so vN+1 immediately acquires ownership, keep retrying VLDRAIN on all
         * OPEN sessions, freeze uplink reconnects, and exit once in-flight streams reach 0. */
        if (draining && !drain_started) {
            drain_started = 1;
            drain_started_at = gw.now;
            vlink_node_stop_accepting(gw.node);
            if (holds_lock && lock_fp) {
                struct flock unlk = {.l_type = F_UNLCK, .l_whence = SEEK_SET};
                (void)fcntl(fileno(lock_fp), F_SETLK, &unlk);
                holds_lock = 0;
            }
            fprintf(stderr, "DRAINING (advisory=30s, no forced close)\n");
        }
        if (drain_started) {
            unsigned active_fwd = 0;
            for (size_t i = 0; i < MAX_CLIENTS; ++i) {
                client *cl = &gw.clients[i];
                if (!cl->session || vlink_session_get_state(cl->session) != VLINK_OPEN) continue;
                if (!cl->drain_sent && vlink_session_send_drain(cl->session, 30) == VLINK_OK) {
                    cl->drain_sent = 1;
                }
                active_fwd += vlink_session_forward_count(cl->session);
            }
            if (active_fwd) drain_started_at = gw.now;
            if (active_fwd == 0 && gw.now >= drain_started_at + 2000ULL) {
                fprintf(stderr, "DRAINED (active_fwd=%u)\n", active_fwd);
                break;
            }
        }
        if (gw.now >= last_role_sweep + 1000ULL) {
            last_role_sweep = gw.now;
            for (size_t i = 0; i < gw.count; ++i)
                if (gw.services[i].owner) refresh_routes(&gw.services[i]);
        }
        if (gw.invite.svc && gw.now >= gw.invite.expires) cancel_invite();
        if (gw.sc_ticket.active && gw.now >= gw.sc_ticket.expires_ms) cancel_shortcode();
        for (size_t i = 0; i < gw.count; ++i) {
            service *s = &gw.services[i];
            if (s->owner && (!vlink_service_live(&s->lease, gw.now) ||
                vlink_session_get_state(s->owner) != VLINK_OPEN)) withdraw(s);
        }
#ifdef VLINKD_NAMED
        /* Only the lock-holding active instance may register/reconnect --relay uplinks;
         * draining vN never re-registers so vN and vN+1 cannot ping-pong kick each other. */
        if (holds_lock && !drain_started) relay_step();
        report_relay();
#endif
        for (size_t i = 0; i < MAX_CLIENTS; ++i) if (gw.clients[i].session) process(&gw.clients[i]);
        if (!stopping && vlink_poll(gw.node, 5) < 0 && errno != EINTR) return 1;
    }
    return 0;
}

static int read_handoff_key_file(uint8_t out[32]) {
    int flags = O_RDONLY;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open("handoff.key", flags);
    if (fd < 0) return 0;
    struct stat st;
    int ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
              (st.st_mode & 077) == 0 && st.st_size == 32 && read(fd, out, 32) == 32);
    close(fd);
    return ok;
}

static int load_or_create_handoff_key(uint8_t out[32]) {
    if (read_handoff_key_file(out)) return 1;
    if (!random_bytes(out, 32)) return 0;
    char tmp[64];
    snprintf(tmp, sizeof tmp, "handoff.key.tmp.%ld", (long)getpid());
    int wfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (wfd < 0) return read_handoff_key_file(out);
    ssize_t wn = write(wfd, out, 32);
    int synced = (wn == 32 && fsync(wfd) == 0);
    close(wfd);
    if (!synced) { unlink(tmp); return 0; }
    if (link(tmp, "handoff.key") != 0) {
        int err = errno;
        unlink(tmp);
        return (err == EEXIST) ? read_handoff_key_file(out) : 0;
    }
    unlink(tmp);
    return 1;
}

int main(int argc, char **argv) {
    int reuse_port = 0;
    /* Strip optional flags (--reuse-port, --max-clients, --max-routes, --max-uplinks) regardless of position */
    int w = 1;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--reuse-port")) {
            reuse_port = 1;
        } else if (!strcmp(argv[i], "--max-clients")) {
            if (i + 1 >= argc) { fprintf(stderr, "missing value for --max-clients\n"); return 2; }
            unsigned v = number(argv[++i], 16384);
            if (v < 2) { fprintf(stderr, "invalid --max-clients (2..16384)\n"); return 2; }
            MAX_CLIENTS = v;
        } else if (!strcmp(argv[i], "--max-routes")) {
            if (i + 1 >= argc) { fprintf(stderr, "missing value for --max-routes\n"); return 2; }
            unsigned v = number(argv[++i], 65536);
            if (!v) { fprintf(stderr, "invalid --max-routes (1..65536)\n"); return 2; }
            MAX_ROUTES = v;
        } else if (!strcmp(argv[i], "--max-uplinks")) {
            if (i + 1 >= argc) { fprintf(stderr, "missing value for --max-uplinks\n"); return 2; }
            unsigned v = number(argv[++i], 1024);
            if (!v) { fprintf(stderr, "invalid --max-uplinks (1..1024)\n"); return 2; }
#ifdef VLINKD_NAMED
            MAX_UPLINKS = v;
#endif
        } else {
            argv[w++] = argv[i];
        }
    }
    argc = w;
    int valid = argc == 7;
#ifdef VLINKD_NAMED
    if (argc > 7 && ((argc - 7) % 6 == 0) && ((size_t)((argc - 7) / 6) <= MAX_UPLINKS)) {
        valid = 1;
        for (int idx = 7; idx < argc; idx += 6) {
            if (strcmp(argv[idx], "--relay") != 0) { valid = 0; break; }
        }
    }
#endif
    int bind_ok = valid && (private_ip(argv[2]) || !strcmp(argv[2], "::"));
    if (!valid || !bind_ok || !(gw.port = (uint16_t)number(argv[3], 65535)) ||
        !parse_admins(argv[4]) || !(gw.ttl = number(argv[6], 86400))) {
        fprintf(stderr, "usage: vlinkd HOME LAN_IP TCP_PORT ADMIN_ID POLICY TTL_SECONDS\n");
#ifdef VLINKD_NAMED
        fprintf(stderr, "  [--relay IP PORT RELAY_ID CONSUMER_ID ROUTE_NAME]...\n");
#endif
        return 2;
    }
    umask(0077);
    struct stat st;
    FILE *fp = fopen(argv[5], "r");
    FILE *mfp = fp ? open_meta_file(argv[5]) : NULL;
    if (!fp || chdir(argv[1]) || stat(".", &st) || st.st_uid != geteuid() || (st.st_mode & 077)) {
        if (mfp) fclose(mfp);
        fprintf(stderr, "require private identity directory and readable policy\n");
        return 2;
    }
    FILE *lock = fopen("vlinkd.lock", "a");
    if (!lock) return 1;
    int holds_lock = 0;
    {
        struct flock guard = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        if (fcntl(fileno(lock), F_SETLK, &guard) == 0) {
            holds_lock = 1;
        } else if (!reuse_port) {
            return 1;
        }
    }
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = ".";
    options.config.bind_addr = argv[2];
    options.config.tcp_port = gw.port;
    if (!strcmp(argv[2], "::")) {
        /* Dual-stack public direct mode: accept IPv4 + global IPv6 on BOTH TCP and UDP! */
        options.config.listen_port = gw.port;
        gw.public_direct = 1;
    }
    options.reuse_port = reuse_port;
    if (vlink_open(&options, &gw.node)) return 1;
    const char *prot_env = getenv("VLINK_PROTECTED_SERVICE");
    if (prot_env && vlink_service_name_valid(prot_env) && strlen(prot_env) < sizeof gw.protected_service) {
        strcpy(gw.protected_service, prot_env);
    }
    const char *prot_cons = getenv("VLINK_PROTECTED_CONSUMER");
    if (prot_cons && vlink_service_key_valid(prot_cons)) {
        snprintf(gw.relay_consumer, sizeof gw.relay_consumer, "%s", prot_cons);
    }
    if (!load_or_create_handoff_key(gw.handoff_key)) return 1;
    gw.clients = calloc(MAX_CLIENTS, sizeof(client));
    gw.routes = calloc(MAX_ROUTES, sizeof(route));
#ifdef VLINKD_NAMED
    uplinks = calloc(MAX_UPLINKS, sizeof(relay_uplink));
    if (!gw.clients || !gw.routes || !uplinks) {
        free(gw.clients); free(gw.routes); free(uplinks);
        fprintf(stderr, "out of memory\n");
        return 1;
    }
#else
    if (!gw.clients || !gw.routes) {
        free(gw.clients); free(gw.routes);
        fprintf(stderr, "out of memory\n");
        return 1;
    }
#endif
    int ready = load(fp, argv[2]);
    fclose(fp);
    if (ready) load_meta_fp(mfp);
    else if (mfp) fclose(mfp);
#ifdef VLINKD_NAMED
    for (int idx = 7; ready && idx < argc; idx += 6) {
        ready = configure_relay(argv + idx + 1);
        /* Protect the first non-admin relay bridge consumer (e.g. vlink-access on home/mobile/tls) */
        if (ready && !gw.relay_consumer[0] && !is_admin(argv[idx + 4]) &&
            vlink_service_key_valid(argv[idx + 4])) {
            snprintf(gw.relay_consumer, sizeof gw.relay_consumer, "%s", argv[idx + 4]);
        }
    }
#endif
    int rc = 2;
    const char *scopes[MAX_SERVICES];
    for (size_t i = 0; i < gw.count; ++i) scopes[i] = gw.services[i].scope;
    /* Defer grants_reconcile until this instance actually holds vlinkd.lock so a failed
     * blue/green candidate never mutates grants.sqlite out from under the running instance. */
    if (ready && sqlite3_open("grants.sqlite", &gw.db) == SQLITE_OK && grants_init(gw.db) &&
        (!holds_lock || grants_reconcile(gw.db, vlink_node_public_key(gw.node), scopes, (int)gw.count))) {
        signal(SIGTERM, stop);
        signal(SIGINT, stop);
        signal(SIGUSR1, start_drain);
        signal(SIGPIPE, SIG_IGN);
        vlink_node_set_accept(gw.node, accepted, NULL);
        printf("READY %u\n", (unsigned)gw.port);
        fflush(stdout);
        rc = run(lock, holds_lock, scopes, (int)gw.count);
    } else fprintf(stderr, "invalid policy, unpaired key or database unavailable\n");
    for (size_t i = 0; i < MAX_CLIENTS; ++i) if (gw.clients[i].session) detach(&gw.clients[i]);
#ifdef VLINKD_NAMED
    for (size_t k = 0; k < uplink_count; ++k) vlink_named_close(uplinks[k].link);
#endif
    cancel_shortcode();
    sqlite3_close(gw.db);
    vlink_node_close(gw.node);
    for (volatile size_t wi = 0; wi < sizeof gw.handoff_key; ++wi) gw.handoff_key[wi] = 0;
    free(gw.clients);
    free(gw.routes);
#ifdef VLINKD_NAMED
    free(uplinks);
#endif
    fclose(lock);
    return rc;
}
