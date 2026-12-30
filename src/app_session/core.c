#include "internal.h"
#include <vlink/peer.h>
#include <string.h>

static vlink_result core_identify(vlink_app_session *s) {
    vlink_session *core = s->io;
    if (vlink_session_get_state(core) == VLINK_CLOSED) return VLINK_E_CLOSED;
    /* Forget and node destruction synchronously invalidate our private lease. */
    if (s->identified) return VLINK_OK;
    vlink_peer peer;
    vlink_result r = vlink_session_peer(core, &peer);
    if (r) return r;
    char id[65];
    if (vlink_peer_device_id(&peer, id) || (s->device_id[0] && strcmp(s->device_id, id)))
        return VLINK_E_IDENTITY;
    memcpy(s->device_id, id, sizeof id);
    s->peer.device_id = s->device_id;
    s->peer.evidence = VLINK_APP_DEVICE_PIN;
    return VLINK_OK;
}

static vlink_result core_write(vlink_app_session *s, uint8_t type, const void *data, uint32_t len) {
    return vl_session_write(s->io, &s->owner, type, data, len);
}

static vlink_result core_send_latest(vlink_app_session *s, uint64_t key, uint16_t ttl,
                                     const void *data, size_t len) {
    return vl_session_send_latest(s->io, &s->owner, key, ttl, data, len);
}

static vlink_result core_recv_latest(vlink_app_session *s, void *buf, size_t cap, size_t *len) {
    return vl_session_recv_latest(s->io, &s->owner, buf, cap, len);
}

static int core_drained(vlink_app_session *s) { return vl_session_control_drained(s->io); }

static void core_close(vlink_app_session *s) {
    vlink_session_close(s->io);
    vl_session_unclaim(s->io, &s->owner);
}

static const vl_app_ops core_ops = {
    .identify = core_identify, .write = core_write, .drained = core_drained, .close = core_close,
    .send_latest = core_send_latest, .recv_latest = core_recv_latest, .rebind = vlink_app_rebind_core
};

static void invalidate(void *ctx, vlink_result reason) {
    vl_app_finish(ctx, reason, 0);
}

static vlink_result claim(vlink_app_session *s, vlink_session *core) {
    s->owner.ctx = s;
    s->owner.invalidate = invalidate;
    vlink_result r = vl_session_claim(core, &s->owner);
    if (r) return r;
    s->io = core;
    return VLINK_OK;
}

static vlink_result prepare(const vlink_app_options *opt, vlink_app_session **out) {
    return vl_app_create(opt, &core_ops, VLINK_APP_MESSAGE | VLINK_APP_LATEST,
                         VLINK_MESSAGE_MAX, 0, out);
}

vlink_result vlink_app_bind_core(vlink_session *core, const vlink_app_options *opt,
                                 vlink_app_session **out) {
    vlink_result r = prepare(opt, out);
    if (r) return r;
    r = claim(*out, core);
    if (r) { vlink_app_destroy(*out); *out = NULL; }
    return r;
}

vlink_result vlink_app_dial(vlink_node *node, const char *id, const vlink_dial_options *dial,
                            const vlink_app_options *opt, vlink_app_session **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!node || !dial || dial->struct_size < sizeof *dial || !!id == !!dial->pairing_text)
        return VLINK_E_INVALID_ARGUMENT;
    vlink_result r = prepare(opt, out);
    if (r) return r;
    vlink_session *core = NULL;
    r = id ? vlink_dial_peer(node, id, dial, &core) : vlink_dial(node, dial, &core);
    if (!r) r = claim(*out, core);
    if (r) {
        if (core) vlink_session_close(core);
        vlink_app_destroy(*out);
        *out = NULL;
    }
    return r;
}

vlink_result vlink_app_rebind_core(vlink_app_session *s, vlink_session *core, uint64_t deadline) {
    if (!s || !core || vl_app_blocked(s) || s->ops != &core_ops) return VLINK_E_INVALID_ARGUMENT;
    if (s->status.state != VLINK_APP_OFFLINE) return VLINK_E_REJECTED;
    vlink_peer peer;
    vlink_result r = vlink_session_peer(core, &peer);
    if (r == VLINK_E_WOULD_BLOCK || r == VLINK_E_CLOSED) return r;
    char id[65];
    if (r || vlink_peer_device_id(&peer, id) || strcmp(id, s->device_id)) {
        vl_app_finish(s, VLINK_E_IDENTITY, 0);
        return VLINK_E_IDENTITY;
    }
    r = claim(s, core);
    if (!r) vl_app_begin(s, deadline);
    return r;
}
