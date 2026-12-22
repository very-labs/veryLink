#include <vlink/named.h>
#include <vlink/race.h>
#include "wire.h"
#include <stdlib.h>
#include <string.h>

struct vlink_named {
    vlink_node *node;
    vlink_session *via, *inner;
    vlink_stream *stream;
    int publish, registered, active, ready, session_mode, wildcard_peer;
    char name[96], relay[65], peer[65], active_peer[65];
    uint64_t sequence, pending, lease, generation, renew, expires, deadline, now;
    vl_msg route;
};

static const char *expected_peer(const vlink_named *c) {
    if (!c) return "";
    return c->wildcard_peer ? c->active_peer : c->peer;
}

static int authenticated(vlink_session *s, const char *id) {
    if (!id || !*id) return 0;
    vlink_peer p;
    char actual[65];
    return !vlink_session_peer(s, &p) && !vlink_peer_device_id(&p, actual) && !strcmp(id, actual);
}

static int relay_only(vlink_session *s) {
    vlink_path_snapshot direct, relay;
    return !vlink_session_path_snapshot(s, 0, &direct) && !direct.active && !direct.validated &&
           !direct.sent_packets && !direct.received_packets &&
           !vlink_session_path_snapshot(s, 1, &relay) && relay.id == VLINK_PATH_RELAY_ID &&
           relay.active && relay.validated && relay.sent_packets && relay.received_packets;
}

static void accepted(void *ctx, vlink_session *s) {
    vlink_named *c = ctx;
    if (!c->active || c->inner || !vlink_session_uses_relay(s, c->via, c->route.route) ||
        !authenticated(s, expected_peer(c)) || !relay_only(s) || vlink_session_retain(s)) {
        vlink_session_close(s);
        return;
    }
    c->inner = s;
}

vlink_result vlink_named_accept_session(vlink_named *c, vlink_session *s) {
    if (!c || !s || !c->session_mode || !c->publish || !c->registered || !c->active || c->inner ||
        !vlink_session_uses_relay(s, c->via, c->route.route) ||
        !authenticated(c->via, c->relay) || !authenticated(s, expected_peer(c)) || !relay_only(s))
        return VLINK_E_REJECTED;
    if (vlink_session_enable_messages(s) || vlink_session_retain(s)) return VLINK_E_IO;
    c->inner = s;
    return VLINK_OK;
}

static const char *service_name(const vlink_named *c) { return strrchr(c->name, '/') + 1; }

static vlink_stream *serve(void *ctx, vlink_session *s, const char *name, uint8_t channel) {
    vlink_named *c = ctx;
    if (!c->registered || s != c->inner || c->stream || strcmp(service_name(c), name) ||
        !authenticated(s, expected_peer(c)) || !authenticated(c->via, c->relay)) return NULL;
    c->stream = vlink_stream_from_channel(s, channel);
    return c->stream;
}

static void drop(vlink_named *c) {
    if (c->active) vlink_relay_stop(c->via);
    if (c->inner) {
        vlink_session_close(c->inner);
        vlink_session_release(c->inner);
    }
    c->inner = NULL;
    c->stream = NULL;
    c->active = c->ready = 0;
    c->active_peer[0] = '\0';
    c->deadline = 0;
}

void vlink_named_close(vlink_named *c) {
    if (!c) return;
    if (c->publish && !c->session_mode) {
        vlink_node_set_accept(c->node, NULL, NULL);
        vlink_node_set_service(c->node, NULL, NULL);
    }
    drop(c);
    if (c->registered) {
        vl_msg m = {.type = VL_UNREGISTER, .request = ++c->sequence,
                    .lease = c->lease, .generation = c->generation};
        (void)vl_send(c->via, &m);
    }
    vlink_session_close(c->via);
    vlink_session_release(c->via);
    free(c);
}

static vlink_result start(vlink_node *node, vlink_named_role role, const char *host,
                          uint16_t port, const char *relay_id, const char *peer_id,
                          const char *name, uint64_t now_ms, vlink_named **out, int session_mode) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    int wildcard = (role == VLINK_NAMED_PUBLISH && peer_id && !strcmp(peer_id, "*"));
    if (!node || !host || !port || !name || !relay_id || !peer_id ||
        (role != VLINK_NAMED_PUBLISH && role != VLINK_NAMED_DIAL) || !vl_valid_name(name) ||
        !vl_valid_id(relay_id) || (!wildcard && !vl_valid_id(peer_id)) || !strcmp(relay_id, peer_id))
        return VLINK_E_INVALID_ARGUMENT;
    vlink_peer p;
    if ((!wildcard && vlink_node_peer(node, peer_id, &p)) || vlink_node_peer(node, relay_id, &p))
        return VLINK_E_NOT_PAIRED;
    vlink_named *c = calloc(1, sizeof *c);
    if (!c) return VLINK_E_NO_MEMORY;
    c->node = node;
    c->session_mode = session_mode;
    c->publish = role == VLINK_NAMED_PUBLISH;
    c->wildcard_peer = wildcard;
    c->now = now_ms;
    c->deadline = now_ms + 8000;
    strcpy(c->name, name);
    strcpy(c->relay, relay_id);
    strcpy(c->peer, peer_id);
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.transport = VLINK_TRANSPORT_TCP;
    d.host = host;
    d.tcp_port = port;
    d.timeout_ms = 5000;
    vlink_result r = vlink_dial_peer(node, relay_id, &d, &c->via);
    if (r) { free(c); return r; }
    if (vlink_session_enable_messages(c->via) || vlink_session_retain(c->via)) {
        vlink_session_close(c->via);
        free(c);
        return VLINK_E_IO;
    }
    if (c->publish && !session_mode) {
        vlink_node_set_accept(node, accepted, c);
        vlink_node_set_service(node, serve, c);
    }
    *out = c;
    return VLINK_OK;
}

vlink_result vlink_named_start(vlink_node *node, vlink_named_role role, const char *host,
                               uint16_t port, const char *relay_id, const char *peer_id,
                               const char *name, uint64_t now_ms, vlink_named **out) {
    return start(node, role, host, port, relay_id, peer_id, name, now_ms, out, 0);
}

vlink_result vlink_named_start_session(vlink_node *node, vlink_named_role role, const char *host,
                                       uint16_t port, const char *relay_id, const char *peer_id,
                                       const char *name, uint64_t now_ms, vlink_named **out) {
    return start(node, role, host, port, relay_id, peer_id, name, now_ms, out, 1);
}

vlink_session *vlink_named_session(const vlink_named *c) {
    return c && c->session_mode && c->ready ? c->inner : NULL;
}

static vlink_result request(vlink_named *c) {
    vl_msg m = {.request = ++c->sequence};
    if (c->registered) {
        m.type = VL_RENEW;
        m.lease = c->lease;
        m.generation = c->generation;
    } else {
        m.type = c->publish ? VL_REGISTER : VL_OPEN;
        strcpy(m.name, c->name);
        if (!c->publish) strcpy(m.peer, c->peer);
    }
    if (vl_send(c->via, &m)) return VLINK_E_IO;
    c->pending = m.request;
    return VLINK_OK;
}

static vlink_result reply(vlink_named *c, const vl_msg *src, uint8_t type) {
    vl_msg m = {.type = type, .request = src->request};
    memcpy(m.route, src->route, sizeof m.route);
    return vl_send(c->via, &m) ? VLINK_E_IO : VLINK_OK;
}

static vlink_result receive(vlink_named *c, const vl_msg *m) {
    if (m->type == VL_CLOSE) {
        if (!c->active || c->route.request != m->request || memcmp(c->route.route, m->route, 12)) return VLINK_OK;
        drop(c);
        return c->publish ? VLINK_OK : VLINK_E_CLOSED;
    }
    if (m->type == VL_OFFER && c->publish) {
        if (!c->registered || c->active || strcmp(m->name, c->name)) return reply(c, m, VL_REJECT);
        if (c->wildcard_peer) {
            vlink_peer lp;
            const char *self_pub = vlink_node_public_key(c->node);
            if (!vl_valid_id(m->peer) || !strcmp(m->peer, c->relay) ||
                !self_pub || !strcmp(m->peer, self_pub) ||
                vlink_node_peer(c->node, m->peer, &lp) != VLINK_OK)
                return reply(c, m, VL_REJECT);
            strcpy(c->active_peer, m->peer);
        } else if (strcmp(m->peer, c->peer) != 0) {
            return reply(c, m, VL_REJECT);
        }
        if (vlink_relay_accept(c->via, c->relay, expected_peer(c), m->route, 5000)) {
            c->active_peer[0] = '\0';
            return reply(c, m, VL_REJECT);
        }
        c->active = 1;
        c->route = *m;
        c->deadline = c->now + 6000;
        return reply(c, m, VL_READY);
    }
    if (!c->pending || m->request != c->pending) return VLINK_E_INTEGRITY;
    c->pending = 0;
    if (m->type == VL_BUSY) return VLINK_E_WOULD_BLOCK;
    if (m->type == VL_UNAVAILABLE) return VLINK_E_REJECTED;
    if (m->type == VL_LEASE && c->publish) {
        uint64_t ttl_ms = (uint64_t)m->ttl * 1000;
        if (!m->ttl || m->ttl > 86400 || c->now > UINT64_MAX - ttl_ms || !m->lease || !m->generation ||
            (c->registered && (m->lease != c->lease || m->generation != c->generation)))
            return VLINK_E_INTEGRITY;
        if (!c->registered) c->deadline = 0;
        c->registered = 1;
        c->lease = m->lease;
        c->generation = m->generation;
        c->expires = c->now + ttl_ms;
        c->renew = c->now + ttl_ms / 3;
        return VLINK_OK;
    }
    if (m->type != VL_GO || c->publish || c->active) return VLINK_E_INTEGRITY;
    vlink_result r = vlink_relay_dial(c->via, c->relay, c->peer, m->route, 5000, &c->inner);
    if (r) return r;
    c->active = 1;
    c->route = *m;
    if (vlink_session_retain(c->inner)) {
        vlink_session_close(c->inner);
        c->inner = NULL;
        return VLINK_E_IO;
    }
    if (c->session_mode && vlink_session_enable_messages(c->inner)) return VLINK_E_IO;
    return VLINK_OK;
}

static vlink_result end_route(vlink_named *c) {
    vlink_result r = reply(c, &c->route, VL_CLOSE);
    drop(c);
    return r;
}

vlink_result vlink_named_step(vlink_named *c, uint64_t now_ms) {
    if (!c || now_ms < c->now) return VLINK_E_INVALID_ARGUMENT;
    c->now = now_ms;
    if (c->registered && now_ms >= c->expires) return VLINK_E_TIMEOUT;
    if (c->deadline && now_ms >= c->deadline) {
        if (!c->publish || !c->active) return VLINK_E_TIMEOUT;
        return end_route(c);
    }
    if (vlink_session_get_state(c->via) == VLINK_CLOSED) return VLINK_E_CLOSED;
    if (vlink_session_get_state(c->via) != VLINK_OPEN) return VLINK_OK;
    if (!authenticated(c->via, c->relay)) return VLINK_E_IDENTITY;
    if (!c->sequence || (c->registered && !c->pending && now_ms >= c->renew)) {
        vlink_result r = request(c);
        if (r) return r;
    }
    for (int i = 0; i < 8; ++i) {
        vl_msg m;
        int rc = vl_recv(c->via, &m);
        if (rc < 0) return VLINK_E_INTEGRITY;
        if (rc > 0) break;
        vlink_result r = receive(c, &m);
        if (r) return r;
    }
    if (!c->inner || vlink_session_get_state(c->inner) == VLINK_CONNECTING) return VLINK_OK;
    if (vlink_session_get_state(c->inner) == VLINK_CLOSED)
        return c->publish ? end_route(c) : VLINK_E_CLOSED;
    if (!authenticated(c->inner, expected_peer(c)) || !relay_only(c->inner)) return VLINK_E_IDENTITY;
    if (!c->session_mode && !c->publish && !c->stream && vlink_stream_open(c->inner, service_name(c), &c->stream))
        return VLINK_E_IO;
    if (c->stream && vlink_stream_eof(c->stream)) return c->publish ? end_route(c) : VLINK_E_CLOSED;
    if (c->session_mode || (c->stream && vlink_stream_ready(c->stream))) {
        if (c->publish && !c->ready) {
            vlink_result r = reply(c, &c->route, VL_ESTABLISHED);
            if (r) return r;
        }
        c->ready = 1;
        c->deadline = 0;
    }
    return VLINK_OK;
}

int vlink_named_published(const vlink_named *c) { return c && c->registered; }
int vlink_named_busy(const vlink_named *c) { return c && (c->active || c->inner != NULL); }
const char *vlink_named_active_peer(const vlink_named *c) {
    if (!c || !c->active) return NULL;
    const char *p = expected_peer(c);
    return (p && *p) ? p : NULL;
}
void vlink_named_carrier_stats(const vlink_named *c, vlink_stats *out) {
    if (!out) return;
    *out = (vlink_stats){0};
    if (c) vlink_session_stats(c->via, out);
}
vlink_stream *vlink_named_stream(const vlink_named *c) { return c && c->ready ? c->stream : NULL; }

vlink_result vlink_named_finish(vlink_named *c, int reopen, uint64_t now_ms) {
    if (!c || !c->ready || now_ms < c->now || (reopen && c->publish)) return VLINK_E_INVALID_ARGUMENT;
    c->now = now_ms;
    vlink_result r = end_route(c);
    if (r || !reopen) return r;
    c->deadline = now_ms + 8000;
    return request(c);
}
