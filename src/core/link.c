#include "core/link.h"
#include <stdlib.h>
#include <string.h>

struct vlink_link {
    vlink_link *next;
    vlink_node *node;
    char id[65];
    vlink_policy_input policy;
    vlink_endpoint endpoints[VLINK_MAX_PATHS];
    vlink_dial_race *race;
    vlink_link_status status;
    uint32_t window_ms;
    uint64_t deadline, retry_at;
    unsigned failures;
};

static uint64_t until(uint64_t now, uint32_t delay) {
    return now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
}

static vlink_result start(vlink_link *l, const vlink_policy_input *policy,
                          const vlink_endpoint *endpoints, uint64_t now) {
    if (now >= l->deadline) return VLINK_E_TIMEOUT;
    vlink_dial_race *race = NULL;
    uint64_t left = l->deadline - now;
    uint32_t budget = left > l->window_ms ? l->window_ms : (uint32_t)left;
    vlink_result rc = vlink_dial_race_open(l->node, l->id, policy, endpoints, budget, &race);
    if (rc) return rc;
    vlink_dial_race_close(l->race);
    l->race = race;
    if (policy != &l->policy) {
        l->policy = *policy;
        memcpy(l->endpoints, endpoints, (size_t)policy->npaths * sizeof *endpoints);
    }
    return VLINK_OK;
}

vlink_result vlink_link_open(vlink_node *node, const char *id, const vlink_policy_input *policy,
                             const vlink_endpoint *endpoints, uint32_t window_ms, vlink_link **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!node || !id || !window_ms) return VLINK_E_INVALID_ARGUMENT;
    uint64_t now;
    vlink_link **head = vl_node_links(node, &now);
    if (!head) return VLINK_E_WOULD_BLOCK;
    vlink_peer peer;
    vlink_result rc = vlink_node_peer(node, id, &peer);
    if (rc) return rc == VLINK_E_NOT_FOUND ? VLINK_E_NOT_PAIRED : rc;
    char canonical[65];
    if (vlink_peer_device_id(&peer, canonical)) return VLINK_E_IDENTITY;
    unsigned count = 0;
    for (vlink_link *it = *head; it; it = it->next) {
        if (!strcmp(it->id, canonical) || ++count >= 16) return VLINK_E_WOULD_BLOCK;
    }
    vlink_link *l = calloc(1, sizeof *l);
    if (!l) return VLINK_E_NO_MEMORY;
    l->node = node;
    memcpy(l->id, canonical, sizeof canonical);
    l->status.candidate = -1;
    l->window_ms = window_ms;
    l->deadline = until(now, window_ms);
    rc = start(l, policy, endpoints, now);
    if (rc) { free(l); return rc; }
    l->next = *head;
    *head = l;
    *out = l;
    return VLINK_OK;
}

vlink_result vlink_link_update(vlink_link *l, const vlink_policy_input *policy,
                               const vlink_endpoint *endpoints) {
    if (!l) return VLINK_E_INVALID_ARGUMENT;
    uint64_t now;
    if (!vl_node_links(l->node, &now)) return VLINK_E_WOULD_BLOCK;
    if (l->status.state == VLINK_LINK_STOPPED) return VLINK_E_CLOSED;
    if (l->status.session) return VLINK_E_WOULD_BLOCK;
    return start(l, policy, endpoints, now);
}

vlink_result vlink_link_get(const vlink_link *l, vlink_link_status *out) {
    if (!l || !out) return VLINK_E_INVALID_ARGUMENT;
    if (!vl_node_links(l->node, NULL)) return VLINK_E_WOULD_BLOCK;
    *out = l->status;
    return VLINK_OK;
}

int vl_links_own(const vlink_link *links, const vlink_session *session) {
    for (const vlink_link *l = links; l; l = l->next)
        if (l->status.session == session) return 1;
    return 0;
}

#ifndef VLINK_OMIT_FORWARD
vlink_session *vl_link_online(const vlink_link *l) {
    return l->status.state == VLINK_LINK_ONLINE ? l->status.session : NULL;
}

vlink_result vlink_forward_listen_link(vlink_link *l, const char *host, uint16_t port,
                                       const char *service, uint16_t *actual_port) {
    if (actual_port) *actual_port = 0;
    if (!l) return VLINK_E_INVALID_ARGUMENT;
    if (!vl_node_links(l->node, NULL)) return VLINK_E_WOULD_BLOCK;
    if (l->status.state == VLINK_LINK_STOPPED) return VLINK_E_CLOSED;
    vlink_peer peer;
    if (vlink_node_peer(l->node, l->id, &peer)) return VLINK_E_NOT_PAIRED;
    return vl_forward_bind_link(l->node, l, host, port, service, actual_port);
}

void vl_links_forget(vlink_link *links) {
    for (vlink_link *l = links; l; l = l->next) {
        vlink_peer peer;
        if (vlink_node_peer(l->node, l->id, &peer)) vl_forward_unlink(l->node, l);
    }
}
#endif

void vlink_link_close(vlink_link *l) {
    if (!l) return;
    vlink_link **slot = vl_node_links(l->node, NULL);
    if (!slot) return;
    while (*slot != l) slot = &(*slot)->next;
    *slot = l->next;
#ifndef VLINK_OMIT_FORWARD
    vl_forward_unlink(l->node, l);
#endif
    vlink_dial_race_close(l->race);
    if (l->status.session) {
        vlink_session_close(l->status.session);
        vlink_session_release(l->status.session);
    }
    free(l);
}

uint64_t vl_links_due(const vlink_link *links) {
    uint64_t due = UINT64_MAX;
    for (const vlink_link *l = links; l; l = l->next) {
        if (l->status.session || l->status.state == VLINK_LINK_STOPPED) continue;
        uint64_t wake = l->race ? l->deadline : l->retry_at;
        if (wake < due) due = wake;
    }
    return due;
}

static void step(vlink_link *l, uint64_t now) {
    vlink_link_status *s = &l->status;
    if (s->state == VLINK_LINK_STOPPED) return;
    if (s->session) {
        if (vlink_session_get_state(s->session) != VLINK_CLOSED) return;
        vlink_session_release(s->session);
        s->session = NULL;
        s->state = VLINK_LINK_RECOVERING;
        s->candidate = -1;
        s->result = VLINK_E_CLOSED;
        l->deadline = until(now, l->window_ms);
        l->retry_at = now;
        l->failures = 0;
    }
    vlink_peer peer;
    if (now >= l->deadline || vlink_node_peer(l->node, l->id, &peer)) {
        vlink_dial_race_close(l->race);
        l->race = NULL;
        s->state = VLINK_LINK_STOPPED;
        s->result = now >= l->deadline ? VLINK_E_TIMEOUT : VLINK_E_NOT_PAIRED;
        return;
    }
    vlink_result rc;
    if (!l->race) {
        if (now < l->retry_at) return;
        rc = start(l, &l->policy, l->endpoints, now);
        if (!rc) return;
    } else {
        vlink_session *session = NULL;
        rc = vlink_dial_race_take(l->race, &session, &s->candidate);
        if (rc == VLINK_E_WOULD_BLOCK) return;
        vlink_dial_race_close(l->race);
        l->race = NULL;
        if (!rc) {
            vlink_session_retain(session); /* fresh race winner */
            s->session = session;
            s->generation++;
            s->state = VLINK_LINK_ONLINE;
            s->result = VLINK_OK;
            return;
        }
    }
    s->result = rc;
    if (rc != VLINK_E_WOULD_BLOCK && rc != VLINK_E_UNREACHABLE && rc != VLINK_E_CLOSED && rc != VLINK_E_TIMEOUT) {
        s->state = VLINK_LINK_STOPPED;
        return;
    }
    uint32_t delay = 250u << l->failures;
    if (l->failures < 4) l->failures++;
    l->retry_at = until(now, delay);
    if (l->retry_at > l->deadline) l->retry_at = l->deadline;
}

void vl_links_step(vlink_link *links, uint64_t now) {
    for (vlink_link *l = links; l; l = l->next) {
        if (l->status.state == VLINK_LINK_STOPPED) continue;
        step(l, now);
#ifndef VLINK_OMIT_FORWARD
        if (l->status.state == VLINK_LINK_STOPPED) vl_forward_unlink(l->node, l);
#endif
    }
}
