#include "vlink_web_route.h"

#include <string.h>

/* Strict decimal, including on platforms whose URL parser accepts octal. */
static int decimal(const char **cursor, const char *end, int limit) {
    const char *start = *cursor;
    int value = 0;
    while (*cursor < end && **cursor >= '0' && **cursor <= '9') {
        if (*cursor != start && *start == '0') return -1;
        value = value * 10 + (**cursor - '0');
        if (value > limit) return -1;
        ++*cursor;
    }
    return *cursor == start ? -1 : value;
}

int vlink_web_route_private_url(const char *url, size_t len) {
    if (!url || len < 5 || len > 27 || memcmp(url, "ws://", 5)) return 0;
    const char *p = url + 5, *end = url + len;
    if (end[-1] == '/') --end;
    int ip[4];
    for (int i = 0; i < 4; ++i) {
        ip[i] = decimal(&p, end, 255);
        if (ip[i] < 0 || p == end || *p++ != (i == 3 ? ':' : '.')) return 0;
    }
    if (decimal(&p, end, 65535) < 1 || p != end) return 0;
    return ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
           (ip[0] == 192 && ip[1] == 168);
}

enum { ROUTE_CONNECTING = 1, ROUTE_READY };

static int current(const vlink_web_route *r, uint64_t generation) {
    return r && r->active && r->generation == generation;
}

int vlink_web_route_begin(vlink_web_route *r, uint64_t generation, int paired, int has_backup) {
    if (!r || r->active || r->blocked || generation <= r->generation) return -1;
    if (r->generation && (!paired || !r->paired)) return -1;
    r->generation = generation;
    r->active = ROUTE_CONNECTING;
    r->paired = !!paired;
    r->backup = !!has_backup;
    if (!paired || !has_backup) r->index = 0;
    return (int)r->index;
}

int vlink_web_route_ready(vlink_web_route *r, uint64_t generation) {
    if (!current(r, generation)) return 0;
    r->active = ROUTE_READY;
    r->paired = 1;
    r->failures = 0;
    return 1;
}

uint32_t vlink_web_route_fail(vlink_web_route *r, uint64_t generation,
                              vlink_web_route_reason reason) {
    if (!current(r, generation)) return 0;
    const int same = reason == VLINK_WEB_ROUTE_NO_STATUS && r->active == ROUTE_READY;
    const int outage = reason == VLINK_WEB_ROUTE_TRANSPORT || reason == VLINK_WEB_ROUTE_TIMEOUT;
    r->active = 0;
    if (!r->paired || (!outage && !same)) {
        r->blocked = 1;
        return 0;
    }
    if (r->backup && outage) r->index ^= 1u;
    uint32_t delay = 500u << r->failures;
    if (r->failures < 5) ++r->failures;
    return delay;
}

void vlink_web_route_cancel(vlink_web_route *r, uint64_t generation) {
    if (current(r, generation)) r->active = 0;
}
